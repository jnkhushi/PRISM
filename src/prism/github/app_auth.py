"""GitHub App authentication: App JWTs and installation access tokens.

How it works (TECH_STACK D-04, SECURITY_THREAT_MODEL §5):

1. PRISM signs a short-lived JSON Web Token (JWT) with the App's private key. The JWT proves
   "I am the PRISM GitHub App" and is only accepted by the ``/app/...`` endpoints.
2. PRISM exchanges the JWT for an *installation access token* for one installation. That token
   is what reads repository contents and pull requests. It expires after one hour.

Security rules enforced here:

- Every installation token is scoped to explicit repository IDs and to read-only permissions.
  Asking for any write permission raises an error (publishing is a separate V1 feature).
- If GitHub grants anything other than exactly the requested permissions, the token is
  discarded and an error is raised.
- Tokens are held as ``SecretStr`` and never appear in ``repr()``, exceptions or logs
  (NFR-SEC-1). Error messages never include the response body or any token.

Facts used below were checked against GitHub's documentation on 2026-12-07:
RS256 signing; ``iss`` = the App's client ID (recommended over the App ID); ``iat`` backdated
60 seconds for clock drift; ``exp`` at most 10 minutes ahead;
``POST /app/installations/{installation_id}/access_tokens`` returns 201 with ``token``,
``expires_at`` and ``permissions``; installation tokens last one hour.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, Literal

import httpx
import jwt
from pydantic import SecretStr

from prism.github.rest import rate_limited_until

if TYPE_CHECKING:
    from prism.core.config import Settings

# The only permissions PRISM's MVP ever asks for (D-04).
READ_ONLY_PERMISSIONS: Mapping[str, str] = MappingProxyType(
    {"contents": "read", "metadata": "read", "pull_requests": "read"}
)

JWT_BACKDATE = timedelta(seconds=60)
# GitHub rejects JWTs that expire more than 10 minutes ahead. Nine minutes leaves a margin for
# clock drift between this host and GitHub.
JWT_LIFETIME = timedelta(minutes=9)
# Treat a token as expired a little early so it never expires halfway through a request.
TOKEN_EXPIRY_MARGIN = timedelta(minutes=5)
# GitHub's limit for repositories in one token request.
MAX_REPOSITORIES_PER_TOKEN = 500
REQUEST_TIMEOUT_SECONDS = 15.0
END_TOKEN_TIMEOUT_SECONDS = 5.0
USER_AGENT = "PRISM-GitHub-App"


AuthErrorCode = Literal[
    "credentials",  # the App's client ID or private key is missing, unusable or not accepted
    "refused",  # GitHub gives no token for this installation or repository
    "permissions",  # the token's rights or repositories are not exactly those asked for
    "rate_limited",
    "server",
    "unreachable",
    "malformed",
]


# What is wrong with the App's own credentials, for ``code="credentials"``.
CredentialProblem = Literal["missing", "unreadable", "invalid", "refused"]


class GitHubAppAuthError(Exception):
    """Authentication with GitHub failed. Messages never contain tokens or response bodies.

    ``code`` says whose problem it is, so a wrong setting is never reported as a network fault.
    """

    def __init__(
        self,
        message: str,
        *,
        code: AuthErrorCode,
        status_code: int | None = None,
        retry_at: datetime | None = None,
        problem: CredentialProblem | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.problem = problem
        self.status_code = status_code
        self.retry_at = retry_at


@dataclass(frozen=True)
class GitHubAppCredentials:
    """The App's client ID and private key (PEM)."""

    client_id: str
    private_key: SecretStr = field(repr=False)

    @classmethod
    def from_settings(cls, settings: Settings) -> GitHubAppCredentials:
        """Load credentials, reading the private key from the configured file."""
        if not settings.github_app_client_id or settings.github_app_private_key_file is None:
            raise GitHubAppAuthError(
                "GitHub App is not configured: set PRISM_GITHUB_APP_CLIENT_ID and "
                "PRISM_GITHUB_APP_PRIVATE_KEY_FILE",
                code="credentials",
                problem="missing",
            )
        path = settings.github_app_private_key_file
        try:
            pem = path.read_text(encoding="ascii")
        except (OSError, UnicodeDecodeError) as exc:
            # The path is not secret; its contents are, so they are never included.
            raise GitHubAppAuthError(
                f"Cannot read GitHub App private key file: {path}",
                code="credentials",
                problem="unreadable",
            ) from exc
        return cls(client_id=settings.github_app_client_id, private_key=SecretStr(pem))


@dataclass(frozen=True)
class InstallationToken:
    """A read-only installation access token. Keep it in memory only (NFR-SEC-1)."""

    token: SecretStr = field(repr=False)
    expires_at: datetime
    permissions: Mapping[str, str]
    repository_ids: tuple[int, ...]

    def is_expired(self, now: datetime | None = None) -> bool:
        """True if the token expires within ``TOKEN_EXPIRY_MARGIN``."""
        now = now or datetime.now(UTC)
        return now >= self.expires_at - TOKEN_EXPIRY_MARGIN

    def auth_header(self) -> dict[str, str]:
        """The Authorization header for GitHub API requests made with this token."""
        return {"Authorization": f"Bearer {self.token.get_secret_value()}"}


def create_app_jwt(credentials: GitHubAppCredentials, *, now: datetime | None = None) -> str:
    """Sign a JWT that authenticates as the GitHub App itself."""
    now = now or datetime.now(UTC)
    claims = {
        "iat": int((now - JWT_BACKDATE).timestamp()),
        "exp": int((now + JWT_LIFETIME).timestamp()),
        "iss": credentials.client_id,
    }
    try:
        return jwt.encode(claims, credentials.private_key.get_secret_value(), algorithm="RS256")
    except ValueError, TypeError, jwt.PyJWTError:
        # Deliberately not chained: the original exception may describe the key material.
        raise GitHubAppAuthError(
            "GitHub App private key is not a valid RSA key", code="credentials", problem="invalid"
        ) from None


def mint_installation_token(
    http: httpx.Client,
    credentials: GitHubAppCredentials,
    installation_id: int,
    repository_ids: Sequence[int],
    *,
    api_url: str = "https://api.github.com",
    api_version: str = "2026-03-10",
    permissions: Mapping[str, str] = READ_ONLY_PERMISSIONS,
    now: datetime | None = None,
) -> InstallationToken:
    """Exchange an App JWT for a read-only token limited to ``repository_ids``."""
    _check_request(installation_id, repository_ids, permissions)
    return _request_token(
        http,
        credentials,
        installation_id,
        {"repository_ids": list(repository_ids)},
        dict(permissions),
        tuple(repository_ids),
        api_url=api_url,
        api_version=api_version,
        now=now,
    )


def mint_lookup_token(
    http: httpx.Client,
    credentials: GitHubAppCredentials,
    installation_id: int,
    repository: str,
    *,
    api_url: str = "https://api.github.com",
    api_version: str = "2026-03-10",
    now: datetime | None = None,
) -> InstallationToken:
    """A token that can only look up one repository, given by its name without the owner.

    For ``prism-github-check``, which knows a name and needs the ID that
    ``mint_installation_token`` asks for. It holds the Metadata permission only, so it cannot
    read code or pull requests.
    """
    if not repository or "/" in repository:
        raise ValueError("expected a repository name without its owner")
    requested = {"metadata": "read"}
    _check_request(installation_id, [1], requested)
    return _request_token(
        http,
        credentials,
        installation_id,
        {"repositories": [repository]},
        requested,
        (),
        api_url=api_url,
        api_version=api_version,
        now=now,
    )


def _request_token(
    http: httpx.Client,
    credentials: GitHubAppCredentials,
    installation_id: int,
    scope: Mapping[str, Any],
    requested: dict[str, str],
    repo_ids: tuple[int, ...],
    *,
    api_url: str,
    api_version: str,
    now: datetime | None,
) -> InstallationToken:
    app_jwt = create_app_jwt(credentials, now=now)
    url = f"{api_url.rstrip('/')}/app/installations/{installation_id}/access_tokens"
    try:
        response = http.post(
            url,
            headers={
                "Accept": "application/vnd.github+json",
                "Authorization": f"Bearer {app_jwt}",
                "X-GitHub-Api-Version": api_version,
                "User-Agent": USER_AGENT,
            },
            json={**scope, "permissions": requested},
            timeout=REQUEST_TIMEOUT_SECONDS,
        )
    except httpx.HTTPError as exc:
        raise GitHubAppAuthError(
            f"Could not reach GitHub to mint an installation token ({type(exc).__name__})",
            code="unreachable",
        ) from None

    if response.status_code != 201:
        retry_at = rate_limited_until(response)
        code = "rate_limited" if retry_at else _refusal_code(response.status_code)
        raise GitHubAppAuthError(
            f"GitHub refused the installation token request (HTTP {response.status_code})",
            code=code,
            status_code=response.status_code,
            retry_at=retry_at,
            problem="refused" if code == "credentials" else None,
        )
    return _parse_token_response(response, requested, repo_ids, now=now)


def _refusal_code(status: int) -> AuthErrorCode:
    if status >= 500:
        return "server"
    if status == 401:
        return "credentials"
    return "refused" if status in (403, 404, 422) else "malformed"


def end_installation_token(
    http: httpx.Client,
    token: InstallationToken,
    *,
    api_url: str = "https://api.github.com",
    api_version: str = "2026-03-10",
) -> bool:
    """Make a token useless as soon as it is no longer needed. Never raises for GitHub.

    If it fails, the token still ends by itself within the hour.
    """
    try:
        response = http.delete(
            f"{api_url.rstrip('/')}/installation/token",
            headers={
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": api_version,
                "User-Agent": USER_AGENT,
                **token.auth_header(),
            },
            timeout=END_TOKEN_TIMEOUT_SECONDS,
        )
    except httpx.HTTPError:
        return False
    return response.status_code == 204


def missing_permissions(granted: Mapping[str, str]) -> list[str]:
    """The permissions PRISM needs and an installation does not give, by GitHub's names."""
    return [name for name in sorted(READ_ONLY_PERMISSIONS) if name not in granted]


def _check_request(
    installation_id: int, repository_ids: Sequence[int], permissions: Mapping[str, str]
) -> None:
    if isinstance(installation_id, bool) or not isinstance(installation_id, int):
        raise ValueError("installation_id must be an integer")
    if installation_id <= 0:
        raise ValueError("installation_id must be positive")
    if not repository_ids:
        # An unscoped token could read every repository in the installation.
        raise ValueError("At least one repository ID is required; unscoped tokens are not allowed")
    if len(repository_ids) > MAX_REPOSITORIES_PER_TOKEN:
        raise ValueError(f"At most {MAX_REPOSITORIES_PER_TOKEN} repositories per token")
    for repo_id in repository_ids:
        if isinstance(repo_id, bool) or not isinstance(repo_id, int) or repo_id <= 0:
            raise ValueError("Repository IDs must be positive integers")
    if not permissions:
        raise ValueError("At least one permission is required")
    for name, level in permissions.items():
        if level != "read":
            raise ValueError(
                f"Permission {name!r}={level!r} refused: PRISM only requests read access"
            )


def _parse_token_response(
    response: httpx.Response,
    requested: dict[str, str],
    repository_ids: tuple[int, ...],
    *,
    now: datetime | None,
) -> InstallationToken:
    try:
        body: Any = response.json()
    except ValueError:
        raise GitHubAppAuthError(
            "GitHub returned a token response that is not JSON", code="malformed"
        ) from None
    if not isinstance(body, dict):
        raise GitHubAppAuthError("GitHub returned an unexpected token response", code="malformed")

    token = body.get("token")
    expires_raw = body.get("expires_at")
    granted = body.get("permissions")
    if not isinstance(token, str) or not token:
        raise GitHubAppAuthError("GitHub token response has no token", code="malformed")
    if not isinstance(expires_raw, str):
        raise GitHubAppAuthError("GitHub token response has no expiry time", code="malformed")
    try:
        expires_at = datetime.fromisoformat(expires_raw)
    except ValueError:
        raise GitHubAppAuthError(
            "GitHub token response has an invalid expiry time", code="malformed"
        ) from None
    if expires_at.tzinfo is None:
        raise GitHubAppAuthError("GitHub token expiry time has no time zone", code="malformed")
    if expires_at <= (now or datetime.now(UTC)):
        raise GitHubAppAuthError(
            "GitHub returned a token that has already expired", code="malformed"
        )

    # Fail closed: a token with more (or other) permissions than requested is not used.
    if not isinstance(granted, dict) or granted != requested:
        raise GitHubAppAuthError(
            "GitHub granted different permissions than requested; token discarded",
            code="permissions",
        )
    if repository_ids and not _limited_to(body, repository_ids):
        raise GitHubAppAuthError(
            "GitHub's token covers other repositories than requested; token discarded",
            code="permissions",
        )

    return InstallationToken(
        token=SecretStr(token),
        expires_at=expires_at,
        permissions=MappingProxyType(dict(granted)),
        repository_ids=repository_ids,
    )


def _limited_to(body: dict[str, Any], repository_ids: tuple[int, ...]) -> bool:
    """Whether the answer agrees with the repositories asked for. GitHub may leave them out."""
    if body.get("repository_selection", "selected") != "selected":
        return False
    listed = body.get("repositories")
    if listed is None:
        return True
    if not isinstance(listed, list):
        return False
    ids = {item.get("id") if isinstance(item, dict) else None for item in listed}
    return ids == set(repository_ids)
