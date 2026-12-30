"""GitHub App JWT and installation token minting.

GitHub is replaced by httpx.MockTransport, so these tests make no network calls. The RSA key is
generated fresh for the test run and is not a real GitHub App key.
"""

import json
import logging
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from pydantic import SecretStr

from prism.api.webhooks import github_signature
from prism.core.config import Settings
from prism.core.logging import ScrubbingFormatter
from prism.github.app_auth import (
    READ_ONLY_PERMISSIONS,
    GitHubAppAuthError,
    GitHubAppCredentials,
    InstallationToken,
    create_app_jwt,
    end_installation_token,
    mint_installation_token,
)

NOW = datetime(2026, 12, 7, 12, 0, 0, tzinfo=UTC)
CLIENT_ID = "Iv23liTESTCLIENTID"
FAKE_TOKEN = "ghs_123456_eyJhbGciOiJSUzI1NiJ9.eyJmYWtlIjoidG9rZW4ifQ.ZmFrZS1zaWduYXR1cmU"


@pytest.fixture(scope="module")
def private_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture(scope="module")
def credentials(private_key: rsa.RSAPrivateKey) -> GitHubAppCredentials:
    pem = private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode("ascii")
    return GitHubAppCredentials(client_id=CLIENT_ID, private_key=SecretStr(pem))


def _ok_body(**overrides: object) -> dict[str, object]:
    body: dict[str, object] = {
        "token": FAKE_TOKEN,
        "expires_at": "2026-12-07T13:00:00Z",
        "permissions": dict(READ_ONLY_PERMISSIONS),
        "repository_selection": "selected",
    }
    body.update(overrides)
    return body


def _client(handler: Callable[[httpx.Request], httpx.Response]) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(handler))


def _mint(
    credentials: GitHubAppCredentials,
    handler: Callable[[httpx.Request], httpx.Response],
    *,
    repository_ids: Sequence[int] = (1001,),
    permissions: Mapping[str, str] = READ_ONLY_PERMISSIONS,
) -> InstallationToken:
    with _client(handler) as http:
        return mint_installation_token(
            http, credentials, 42, repository_ids, permissions=permissions, now=NOW
        )


# --- JWT --------------------------------------------------------------------------------------


def test_jwt_claims_follow_github_rules(
    credentials: GitHubAppCredentials, private_key: rsa.RSAPrivateKey
) -> None:
    token = create_app_jwt(credentials, now=NOW)

    header = jwt.get_unverified_header(token)
    claims = jwt.decode(
        token,
        private_key.public_key(),
        algorithms=["RS256"],
        options={"verify_exp": False, "verify_iat": False},
    )
    assert header["alg"] == "RS256"
    assert claims["iss"] == CLIENT_ID
    assert claims["iat"] == int(NOW.timestamp()) - 60  # backdated for clock drift
    lifetime = claims["exp"] - int(NOW.timestamp())
    assert 0 < lifetime <= 600  # GitHub's maximum is 10 minutes


def test_key_in_the_format_github_downloads_signs_a_valid_jwt(
    private_key: rsa.RSAPrivateKey, settings: Settings, tmp_path: Path
) -> None:
    # GitHub hands out keys in the older PKCS#1 ("RSA") format, not the PKCS#8 used above.
    pem = private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    ).decode("ascii")
    assert "RSA" in pem.splitlines()[0]
    key_file = tmp_path / "downloaded.pem"
    key_file.write_text(pem, encoding="ascii")
    configured = settings.model_copy(
        update={"github_app_client_id": CLIENT_ID, "github_app_private_key_file": key_file}
    )

    token = create_app_jwt(GitHubAppCredentials.from_settings(configured), now=NOW)

    claims = jwt.decode(
        token,
        private_key.public_key(),
        algorithms=["RS256"],
        options={"verify_exp": False, "verify_iat": False},
    )
    assert claims["iss"] == CLIENT_ID


def test_jwt_signature_does_not_verify_with_another_key(credentials: GitHubAppCredentials) -> None:
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    token = create_app_jwt(credentials, now=NOW)

    with pytest.raises(jwt.InvalidSignatureError):
        jwt.decode(
            token,
            other.public_key(),
            algorithms=["RS256"],
            options={"verify_exp": False, "verify_iat": False},
        )


def test_invalid_private_key_gives_clean_error() -> None:
    bad = GitHubAppCredentials(client_id=CLIENT_ID, private_key=SecretStr("not a key"))

    with pytest.raises(GitHubAppAuthError, match="not a valid RSA key") as info:
        create_app_jwt(bad, now=NOW)
    assert info.value.__cause__ is None
    assert "not a key" not in str(info.value)


def test_credentials_repr_hides_private_key(credentials: GitHubAppCredentials) -> None:
    assert "PRIVATE KEY" not in repr(credentials)


# --- Loading credentials from settings ---------------------------------------------------------


def test_from_settings_requires_configuration(settings: Settings) -> None:
    with pytest.raises(GitHubAppAuthError, match="not configured"):
        GitHubAppCredentials.from_settings(settings)


def test_from_settings_reads_key_file(
    settings: Settings, credentials: GitHubAppCredentials, tmp_path: Path
) -> None:
    key_file = tmp_path / "app.pem"
    key_file.write_text(credentials.private_key.get_secret_value(), encoding="ascii")
    configured = settings.model_copy(
        update={"github_app_client_id": CLIENT_ID, "github_app_private_key_file": key_file}
    )

    loaded = GitHubAppCredentials.from_settings(configured)

    assert loaded == credentials


def test_from_settings_missing_key_file(settings: Settings, tmp_path: Path) -> None:
    configured = settings.model_copy(
        update={
            "github_app_client_id": CLIENT_ID,
            "github_app_private_key_file": tmp_path / "missing.pem",
        }
    )

    with pytest.raises(GitHubAppAuthError, match="Cannot read"):
        GitHubAppCredentials.from_settings(configured)


# --- Minting installation tokens ---------------------------------------------------------------


def test_mint_sends_scoped_read_only_request(credentials: GitHubAppCredentials) -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(201, json=_ok_body())

    token = _mint(credentials, handler, repository_ids=[1001, 1002])

    (request,) = seen
    assert request.method == "POST"
    assert str(request.url) == "https://api.github.com/app/installations/42/access_tokens"
    assert request.headers["X-GitHub-Api-Version"] == "2026-03-10"
    assert request.headers["Accept"] == "application/vnd.github+json"
    assert request.headers["Authorization"].startswith("Bearer eyJ")
    assert json.loads(request.content) == {
        "repository_ids": [1001, 1002],
        "permissions": {"contents": "read", "metadata": "read", "pull_requests": "read"},
    }
    assert token.token.get_secret_value() == FAKE_TOKEN
    assert token.expires_at == datetime(2026, 12, 7, 13, 0, tzinfo=UTC)
    assert token.repository_ids == (1001, 1002)
    assert token.auth_header() == {"Authorization": f"Bearer {FAKE_TOKEN}"}


def test_token_never_appears_in_repr(credentials: GitHubAppCredentials) -> None:
    token = _mint(credentials, lambda _: httpx.Response(201, json=_ok_body()))

    assert FAKE_TOKEN not in repr(token)
    assert FAKE_TOKEN not in str(token)


def test_token_expiry_uses_safety_margin(credentials: GitHubAppCredentials) -> None:
    token = _mint(credentials, lambda _: httpx.Response(201, json=_ok_body()))

    assert not token.is_expired(NOW)
    assert not token.is_expired(token.expires_at - timedelta(minutes=6))
    assert token.is_expired(token.expires_at - timedelta(minutes=4))


@pytest.mark.parametrize(
    "permissions",
    [
        {"contents": "write"},
        {"contents": "read", "pull_requests": "write"},
        {"administration": "admin"},
        {},
    ],
)
def test_write_or_empty_permissions_are_refused_before_calling_github(
    credentials: GitHubAppCredentials, permissions: dict[str, str]
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise AssertionError("GitHub must not be called")

    with pytest.raises(ValueError):
        _mint(credentials, handler, permissions=permissions)


@pytest.mark.parametrize("repository_ids", [[], [0], [-1], [True], list(range(1, 502))])
def test_unscoped_or_invalid_repository_ids_are_refused(
    credentials: GitHubAppCredentials, repository_ids: list[int]
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise AssertionError("GitHub must not be called")

    with pytest.raises(ValueError):
        _mint(credentials, handler, repository_ids=repository_ids)


@pytest.mark.parametrize("status", [401, 403, 404, 422, 500])
def test_github_error_status_raises_without_body(
    credentials: GitHubAppCredentials, status: int
) -> None:
    body = {"message": f"leaky detail {FAKE_TOKEN}"}

    with pytest.raises(GitHubAppAuthError) as info:
        _mint(credentials, lambda _: httpx.Response(status, json=body))

    assert info.value.status_code == status
    assert f"HTTP {status}" in str(info.value)
    assert "leaky" not in str(info.value)


def test_network_error_is_wrapped(credentials: GitHubAppCredentials) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused", request=request)

    with pytest.raises(GitHubAppAuthError, match="Could not reach GitHub"):
        _mint(credentials, handler)


@pytest.mark.parametrize(
    ("response", "message"),
    [
        (httpx.Response(201, text="<html>not json</html>"), "not JSON"),
        (httpx.Response(201, json=["a", "list"]), "unexpected"),
        (httpx.Response(201, json=_ok_body(token="")), "no token"),
        (httpx.Response(201, json=_ok_body(expires_at=None)), "no expiry"),
        (httpx.Response(201, json=_ok_body(expires_at="tomorrow")), "invalid expiry"),
        (httpx.Response(201, json=_ok_body(expires_at="2026-12-07T13:00:00")), "time zone"),
        (httpx.Response(201, json=_ok_body(expires_at="2026-12-07T11:00:00Z")), "already expired"),
    ],
)
def test_malformed_token_responses_are_rejected(
    credentials: GitHubAppCredentials, response: httpx.Response, message: str
) -> None:
    with pytest.raises(GitHubAppAuthError, match=message):
        _mint(credentials, lambda _: response)


@pytest.mark.parametrize(
    "granted",
    [
        {**READ_ONLY_PERMISSIONS, "contents": "write"},  # escalated
        {**READ_ONLY_PERMISSIONS, "issues": "read"},  # extra permission
        {"metadata": "read"},  # missing permissions
        None,
    ],
)
def test_token_with_unexpected_permissions_is_discarded(
    credentials: GitHubAppCredentials, granted: object
) -> None:
    with pytest.raises(GitHubAppAuthError, match="different permissions"):
        _mint(credentials, lambda _: httpx.Response(201, json=_ok_body(permissions=granted)))


@pytest.mark.parametrize(
    ("response", "code"),
    [
        (httpx.Response(401), "credentials"),
        (httpx.Response(403), "refused"),
        (httpx.Response(404), "refused"),
        (httpx.Response(422), "refused"),
        (httpx.Response(429), "rate_limited"),
        (httpx.Response(403, headers={"x-ratelimit-remaining": "0"}), "rate_limited"),
        (httpx.Response(503), "server"),
        (httpx.Response(301), "malformed"),
        (httpx.Response(201, text="<html>"), "malformed"),
        (httpx.Response(201, json=_ok_body(permissions={"metadata": "read"})), "permissions"),
        (httpx.Response(201, json=_ok_body(repositories=[{"id": 1002}])), "permissions"),
        (httpx.Response(201, json=_ok_body(repositories="all")), "permissions"),
        (httpx.Response(201, json=_ok_body(repository_selection="all")), "permissions"),
    ],
)
def test_every_failure_has_a_kind(
    credentials: GitHubAppCredentials, response: httpx.Response, code: str
) -> None:
    with pytest.raises(GitHubAppAuthError) as info:
        _mint(credentials, lambda _: response)
    assert info.value.code == code
    assert (info.value.retry_at is not None) == (code == "rate_limited")
    assert FAKE_TOKEN not in str(info.value)


def test_a_token_can_be_ended_early(credentials: GitHubAppCredentials) -> None:
    token = _mint(credentials, lambda _: httpx.Response(201, json=_ok_body()))
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(204)

    def offline(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused", request=request)

    with _client(handler) as http:
        assert end_installation_token(http, token)
    assert (seen[0].method, seen[0].url.path) == ("DELETE", "/installation/token")
    assert seen[0].headers["Authorization"] == f"Bearer {FAKE_TOKEN}"
    with _client(offline) as http:
        assert not end_installation_token(http, token)


def test_token_does_not_leak_into_logs(
    credentials: GitHubAppCredentials, caplog: pytest.LogCaptureFixture
) -> None:
    token = _mint(credentials, lambda _: httpx.Response(201, json=_ok_body()))
    record = logging.LogRecord(
        "prism", logging.INFO, __file__, 1, "using %s with %r", (token.auth_header(), token), None
    )

    line = ScrubbingFormatter("%(message)s").format(record)

    assert FAKE_TOKEN not in line
    assert "[REDACTED]" in line


def test_the_webhook_signature_matches_githubs_published_example() -> None:
    """From "Validating webhook deliveries" on docs.github.com, not made with PRISM's own code."""
    assert github_signature("It's a Secret to Everybody", b"Hello, World!") == (
        "sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17"
    )
