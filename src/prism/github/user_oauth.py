"""GitHub user sign-in: the OAuth web flow for GitHub Apps, with PKCE.

Facts checked against GitHub's documentation on 2026-12-07:

- Authorize at ``{github}/login/oauth/authorize`` with ``client_id``, ``redirect_uri``,
  ``state`` and PKCE ``code_challenge`` + ``code_challenge_method=S256`` (``plain`` is not
  supported; the challenge is 43 characters).
- Exchange the code at ``{github}/login/oauth/access_token`` with ``client_id``,
  ``client_secret``, ``code``, ``redirect_uri`` and ``code_verifier``.
- User tokens start with ``ghu_`` and last 8 hours; refresh tokens start with ``ghr_`` and last
  6 months, when the App has token expiration enabled.
- Errors can come back as HTTP 200 with an ``error`` field, so the body is always checked.

Nothing here logs or raises with a token or a response body in the message.
"""

import base64
import hashlib
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, Literal
from urllib.parse import urlencode

import httpx
from pydantic import BaseModel, ConfigDict, Field, SecretStr, ValidationError

from prism.core.crypto import new_token

REQUEST_TIMEOUT_SECONDS = 15.0
USER_AGENT = "PRISM-GitHub-App"
# Error codes GitHub documents for the token endpoint. Anything else is reported as "other".
KNOWN_OAUTH_ERRORS = frozenset(
    {
        "incorrect_client_credentials",
        "redirect_uri_mismatch",
        "bad_verification_code",
        "bad_refresh_token",
        "unverified_user_email",
        "access_denied",
    }
)


# GitHub gave no real answer. The same request may work in a minute, so nobody is signed out for it.
TEMPORARY = frozenset({"unreachable", "server"})


class GitHubOAuthError(Exception):
    """Sign-in with GitHub failed. ``code`` is a short, fixed, non-secret reason."""

    def __init__(self, message: str, *, code: str) -> None:
        super().__init__(message)
        self.code = code

    @property
    def temporary(self) -> bool:
        return self.code in TEMPORARY


@dataclass(frozen=True)
class PkcePair:
    verifier: str = field(repr=False)
    challenge: str


def new_pkce_pair() -> PkcePair:
    """A random PKCE verifier and its S256 challenge (both 43 characters)."""
    verifier = new_token()
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return PkcePair(verifier=verifier, challenge=challenge)


def build_authorize_url(
    *, github_web_url: str, client_id: str, redirect_uri: str, state: str, code_challenge: str
) -> str:
    query = urlencode(
        {
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "state": state,
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
            "allow_signup": "false",
        }
    )
    return f"{github_web_url.rstrip('/')}/login/oauth/authorize?{query}"


@dataclass(frozen=True)
class UserTokens:
    access_token: SecretStr = field(repr=False)
    access_expires_at: datetime | None
    refresh_token: SecretStr | None = field(repr=False)
    refresh_expires_at: datetime | None


class GitHubUser(BaseModel):
    """The fields PRISM keeps from ``GET /user``. Everything else is ignored."""

    model_config = ConfigDict(extra="ignore")

    id: int = Field(gt=0)
    login: str = Field(min_length=1, max_length=39)
    name: str | None = Field(default=None, max_length=255)
    avatar_url: str | None = Field(default=None, max_length=2048)


def exchange_code(
    http: httpx.Client,
    *,
    github_web_url: str,
    client_id: str,
    client_secret: SecretStr,
    code: str,
    redirect_uri: str,
    code_verifier: str,
    now: datetime | None = None,
) -> UserTokens:
    """Exchange an authorization code (plus PKCE verifier) for user tokens."""
    return _token_request(
        http,
        github_web_url,
        {
            "client_id": client_id,
            "client_secret": client_secret.get_secret_value(),
            "code": code,
            "redirect_uri": redirect_uri,
            "code_verifier": code_verifier,
        },
        now=now or datetime.now(UTC),
    )


def refresh_user_token(
    http: httpx.Client,
    *,
    github_web_url: str,
    client_id: str,
    client_secret: SecretStr,
    refresh_token: SecretStr,
    now: datetime | None = None,
) -> UserTokens:
    """Swap a refresh token for new tokens. GitHub invalidates the old pair once used."""
    return _token_request(
        http,
        github_web_url,
        {
            "client_id": client_id,
            "client_secret": client_secret.get_secret_value(),
            "grant_type": "refresh_token",
            "refresh_token": refresh_token.get_secret_value(),
        },
        now=now or datetime.now(UTC),
    )


def revoke_grant(
    http: httpx.Client,
    *,
    api_url: str,
    api_version: str,
    client_id: str,
    client_secret: SecretStr,
    access_token: SecretStr,
) -> bool:
    """Withdraw the user's authorization at GitHub. Every token PRISM holds for them dies.

    False means GitHub did not confirm it; the caller still deletes its own copy.
    """
    return _revoke("grant", http, api_url, api_version, client_id, client_secret, access_token)


def revoke_token(
    http: httpx.Client,
    *,
    api_url: str,
    api_version: str,
    client_id: str,
    client_secret: SecretStr,
    access_token: SecretStr,
) -> bool:
    """End one user token and leave the person's authorization and other sign-ins alone."""
    return _revoke("token", http, api_url, api_version, client_id, client_secret, access_token)


def _revoke(
    what: Literal["grant", "token"],
    http: httpx.Client,
    api_url: str,
    api_version: str,
    client_id: str,
    client_secret: SecretStr,
    access_token: SecretStr,
) -> bool:
    try:
        response = http.request(
            "DELETE",
            f"{api_url.rstrip('/')}/applications/{client_id}/{what}",
            auth=(client_id, client_secret.get_secret_value()),
            headers={
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": api_version,
                "User-Agent": USER_AGENT,
            },
            json={"access_token": access_token.get_secret_value()},
            timeout=REQUEST_TIMEOUT_SECONDS,
        )
    except httpx.HTTPError:
        return False
    return response.status_code == 204


def _token_request(
    http: httpx.Client, github_web_url: str, data: dict[str, str], *, now: datetime
) -> UserTokens:
    try:
        response = http.post(
            f"{github_web_url.rstrip('/')}/login/oauth/access_token",
            headers={"Accept": "application/json", "User-Agent": USER_AGENT},
            # Sent in the form body, not the query string, so secrets never land in URLs.
            data=data,
            timeout=REQUEST_TIMEOUT_SECONDS,
        )
    except httpx.HTTPError as exc:
        raise GitHubOAuthError(
            f"Could not reach GitHub for a token ({type(exc).__name__})", code="unreachable"
        ) from None

    if response.status_code == 429 or response.status_code >= 500:
        raise GitHubOAuthError(
            f"GitHub could not answer the sign-in (HTTP {response.status_code})", code="server"
        )
    body = _json_object(response)
    error = body.get("error")
    if response.status_code != 200 or error is not None:
        reason = error if error in KNOWN_OAUTH_ERRORS else "other"
        raise GitHubOAuthError(
            f"GitHub rejected the sign-in (HTTP {response.status_code}, {reason})", code=reason
        )

    access = body.get("access_token")
    if not isinstance(access, str) or not access:
        raise GitHubOAuthError("GitHub sign-in response has no access token", code="malformed")
    refresh = body.get("refresh_token")
    return UserTokens(
        access_token=SecretStr(access),
        access_expires_at=_expiry(now, body.get("expires_in")),
        refresh_token=SecretStr(refresh) if isinstance(refresh, str) and refresh else None,
        refresh_expires_at=_expiry(now, body.get("refresh_token_expires_in")),
    )


def fetch_user(
    http: httpx.Client, *, api_url: str, api_version: str, access_token: SecretStr
) -> GitHubUser:
    """``GET /user`` with the user's token."""
    try:
        response = http.get(
            f"{api_url.rstrip('/')}/user",
            headers={
                "Accept": "application/vnd.github+json",
                "Authorization": f"Bearer {access_token.get_secret_value()}",
                "X-GitHub-Api-Version": api_version,
                "User-Agent": USER_AGENT,
            },
            timeout=REQUEST_TIMEOUT_SECONDS,
        )
    except httpx.HTTPError as exc:
        raise GitHubOAuthError(
            f"Could not reach GitHub to read the user ({type(exc).__name__})", code="unreachable"
        ) from None
    if response.status_code != 200:
        raise GitHubOAuthError(
            f"GitHub refused to return the user (HTTP {response.status_code})", code="user_lookup"
        )
    try:
        return GitHubUser.model_validate(_json_object(response))
    except ValidationError:
        raise GitHubOAuthError(
            "GitHub returned an unexpected user record", code="malformed"
        ) from None


def _json_object(response: httpx.Response) -> dict[str, Any]:
    try:
        body = response.json()
    except ValueError:
        raise GitHubOAuthError(
            "GitHub returned a response that is not JSON", code="malformed"
        ) from None
    if not isinstance(body, dict):
        raise GitHubOAuthError("GitHub returned an unexpected response", code="malformed")
    return body


def _expiry(now: datetime, seconds: object) -> datetime | None:
    if isinstance(seconds, bool) or not isinstance(seconds, int) or seconds <= 0:
        return None
    return now + timedelta(seconds=seconds)
