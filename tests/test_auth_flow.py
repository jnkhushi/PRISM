"""End-to-end sign-in tests: FastAPI app + real Postgres test database + simulated GitHub.

GitHub is replaced by httpx.MockTransport. All tokens are fake values made for these tests.
"""

import base64
import hashlib
from datetime import timedelta
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from fastapi.testclient import TestClient
from github_fake import (
    ACCESS_TOKEN,
    CLIENT_ID,
    REFRESH_TOKEN,
    UI,
    FakeGitHub,
)
from github_fake import sign_in as _sign_in
from github_fake import start_login as _start
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from prism.api.deps import get_db
from prism.api.main import create_app
from prism.api.sessions import (
    SESSION_COOKIE,
    SESSION_IDLE_TIMEOUT,
    STATE_COOKIE,
    token_context,
)
from prism.core.config import Settings
from prism.core.crypto import TokenCipher, decode_key, sha256_hex
from prism.db.models import (
    AuditLogEntry,
    GitHubUserToken,
    OAuthLoginState,
    User,
    UserSession,
)


def _login_error(response: Any) -> str:  # TestClient returns httpx2 responses
    assert response.status_code == 302
    return parse_qs(urlsplit(response.headers["location"]).query)["login_error"][0]


def _csrf(client: TestClient) -> str:
    token: str = client.get("/api/me").json()["csrf_token"]
    return token


# --- Starting sign-in --------------------------------------------------------------------------


def test_login_redirects_to_github_with_state_and_pkce(client: TestClient, db: Session) -> None:
    response = client.get("/api/auth/github/login")
    location = urlsplit(response.headers["location"])
    params = parse_qs(location.query)

    assert response.status_code == 302
    assert f"{location.scheme}://{location.netloc}{location.path}" == (
        "https://github.com/login/oauth/authorize"
    )
    assert params["client_id"] == [CLIENT_ID]
    assert params["redirect_uri"] == ["http://127.0.0.1:8000/api/auth/github/callback"]
    assert params["code_challenge_method"] == ["S256"]
    assert len(params["code_challenge"][0]) == 43
    state = params["state"][0]
    # The state is bound to this browser by an HttpOnly cookie ...
    set_cookie = response.headers["set-cookie"]
    assert f"{STATE_COOKIE}={state}" in set_cookie
    assert "HttpOnly" in set_cookie and "SameSite=lax" in set_cookie
    # ... and stored server-side only as a hash.
    assert db.get(OAuthLoginState, sha256_hex(state)) is not None
    assert db.scalar(select(func.count()).where(OAuthLoginState.state_hash == state)) == 0


def test_login_redirects_back_to_ui_when_not_configured(settings: Settings, db: Session) -> None:
    app = create_app(settings.model_copy(update={"ui_base_url": UI}))  # no App credentials
    app.dependency_overrides[get_db] = lambda: db
    with TestClient(app, follow_redirects=False) as unconfigured:
        response = unconfigured.get("/api/auth/github/login")

    assert response.status_code == 302
    assert response.headers["location"] == f"{UI}?login_error=not_configured"
    assert db.scalar(select(func.count()).select_from(OAuthLoginState)) == 0


def test_api_calls_get_503_when_not_configured(settings: Settings, db: Session) -> None:
    app = create_app(settings)
    app.dependency_overrides[get_db] = lambda: db
    with TestClient(app) as unconfigured:
        response = unconfigured.post("/api/auth/logout")

    assert response.status_code in (401, 503)
    assert response.headers["content-type"].startswith("application/problem+json")


# --- Completing sign-in ------------------------------------------------------------------------


def test_successful_sign_in(
    client: TestClient, db: Session, github: FakeGitHub, auth_settings: Settings
) -> None:
    params = _start(client)
    response = client.get(
        "/api/auth/github/callback", params={"code": "fake-code", "state": params["state"]}
    )

    assert response.status_code == 302
    assert response.headers["location"] == UI
    # PKCE: the verifier sent to GitHub matches the challenge sent at the start.
    form = github.token_form()
    verifier = form["code_verifier"][0]
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=")
    assert challenge.decode() == params["code_challenge"]
    assert form["client_secret"] == ["fake-client-secret"]
    # The client secret travelled in the body, not the URL.
    token_request = next(r for r in github.requests if r.url.path == "/login/oauth/access_token")
    assert "client_secret" not in str(token_request.url)
    # Session cookie attributes.
    session_cookie = next(
        c for c in response.headers.get_list("set-cookie") if c.startswith(SESSION_COOKIE)
    )
    assert "HttpOnly" in session_cookie and "SameSite=lax" in session_cookie
    assert "Path=/" in session_cookie
    # Server state: user, encrypted tokens, hashed session, state consumed, audit entry.
    user = db.execute(select(User).where(User.github_user_id == 583231)).scalar_one()
    assert (user.login, user.name) == ("octo-tester", "Octo Tester")
    stored = db.get(GitHubUserToken, user.id)
    assert stored is not None
    assert ACCESS_TOKEN.encode() not in stored.access_token_enc
    assert stored.refresh_token_enc is not None
    assert REFRESH_TOKEN.encode() not in stored.refresh_token_enc
    key = auth_settings.token_encryption_key
    assert key is not None
    cipher = TokenCipher(decode_key(key.get_secret_value(), name="k"))
    assert (
        cipher.decrypt(stored.access_token_enc, context=token_context(user.id, "access"))
        == ACCESS_TOKEN
    )
    raw = client.cookies[SESSION_COOKIE]
    assert db.get(UserSession, sha256_hex(raw)) is not None
    assert db.get(UserSession, raw) is None  # raw value never stored
    assert db.get(OAuthLoginState, sha256_hex(params["state"])) is None
    assert db.scalars(
        select(AuditLogEntry.outcome).where(AuditLogEntry.action == "login")
    ).all() == ["success"]


def test_second_sign_in_updates_the_same_user(
    client: TestClient, db: Session, github: FakeGitHub
) -> None:
    _sign_in(client)
    github.user["login"] = "octo-renamed"
    _sign_in(client)

    users = db.scalars(select(User).where(User.github_user_id == 583231)).all()
    assert [u.login for u in users] == ["octo-renamed"]


def test_state_mismatch_is_rejected_without_calling_github(
    client: TestClient, db: Session, github: FakeGitHub
) -> None:
    _start(client)  # sets this browser's state cookie
    other_state = _start(TestClient(client.app, follow_redirects=False))[
        "state"
    ]  # someone else's valid state

    response = client.get(
        "/api/auth/github/callback", params={"code": "fake-code", "state": other_state}
    )

    assert _login_error(response) == "invalid_state"
    assert github.requests == []
    assert SESSION_COOKIE not in client.cookies


def test_missing_state_cookie_is_rejected(client: TestClient, github: FakeGitHub) -> None:
    state = _start(client)["state"]
    client.cookies.delete(STATE_COOKIE, path="/api/auth/github")

    response = client.get("/api/auth/github/callback", params={"code": "c", "state": state})

    assert _login_error(response) == "invalid_state"
    assert github.requests == []


def test_state_cannot_be_replayed(client: TestClient, github: FakeGitHub) -> None:
    state = _start(client)["state"]
    first = client.get("/api/auth/github/callback", params={"code": "c", "state": state})
    client.cookies.set(STATE_COOKIE, state, path="/api/auth/github")  # attacker re-sends it

    second = client.get("/api/auth/github/callback", params={"code": "c", "state": state})

    assert first.headers["location"] == UI
    assert _login_error(second) == "invalid_state"


def test_expired_state_is_rejected(client: TestClient, db: Session, github: FakeGitHub) -> None:
    state = _start(client)["state"]
    row = db.get(OAuthLoginState, sha256_hex(state))
    assert row is not None
    row.expires_at = row.created_at - timedelta(seconds=1)
    db.flush()

    response = client.get("/api/auth/github/callback", params={"code": "c", "state": state})

    assert _login_error(response) == "invalid_state"
    assert github.requests == []


def test_user_denying_access_on_github(client: TestClient, github: FakeGitHub) -> None:
    state = _start(client)["state"]

    response = client.get(
        "/api/auth/github/callback", params={"error": "access_denied", "state": state}
    )

    assert _login_error(response) == "denied"
    assert github.requests == []


@pytest.mark.parametrize(
    "token_response",
    [
        httpx.Response(200, json={"error": "bad_verification_code"}),
        httpx.Response(401, json={"message": "nope"}),
        httpx.Response(200, text="not json"),
        httpx.Response(200, json={"token_type": "bearer"}),
    ],
)
def test_github_token_errors_create_no_session(
    client: TestClient, db: Session, github: FakeGitHub, token_response: httpx.Response
) -> None:
    github.token_response = token_response
    state = _start(client)["state"]

    response = client.get("/api/auth/github/callback", params={"code": "c", "state": state})

    assert _login_error(response) == "github_error"
    assert SESSION_COOKIE not in client.cookies
    assert db.scalar(select(func.count()).select_from(UserSession)) == 0
    assert db.scalars(select(AuditLogEntry.outcome)).all() == ["failure"]


def test_error_redirect_never_echoes_input(client: TestClient) -> None:
    state = _start(client)["state"]

    response = client.get(
        "/api/auth/github/callback",
        params={"error": "<script>alert(1)</script>", "state": state},
    )

    assert "script" not in response.headers["location"]


# --- Using the session -------------------------------------------------------------------------


def test_me_requires_sign_in(client: TestClient) -> None:
    response = client.get("/api/me")

    assert response.status_code == 401
    assert response.json()["type"].endswith("/not-authenticated")


def test_me_returns_user_and_csrf_token(client: TestClient) -> None:
    _sign_in(client)

    body = client.get("/api/me").json()

    assert body["user"]["login"] == "octo-tester"
    assert len(body["csrf_token"]) == 43
    assert ACCESS_TOKEN not in str(body)


def test_csrf_tokens_differ_between_sessions(client: TestClient) -> None:
    _sign_in(client)
    first = _csrf(client)
    client.cookies.clear()
    _sign_in(client)

    assert _csrf(client) != first


@pytest.mark.parametrize("cookie", ["", "garbage", "x" * 500])
def test_unknown_session_cookie_is_rejected(client: TestClient, cookie: str) -> None:
    client.cookies.set(SESSION_COOKIE, cookie)

    assert client.get("/api/me").status_code == 401


def test_absolute_expiry(client: TestClient, db: Session) -> None:
    raw = _sign_in(client)
    row = db.get(UserSession, sha256_hex(raw))
    assert row is not None
    row.expires_at = row.created_at
    db.flush()

    assert client.get("/api/me").status_code == 401


def test_idle_timeout(client: TestClient, db: Session) -> None:
    raw = _sign_in(client)
    row = db.get(UserSession, sha256_hex(raw))
    assert row is not None
    row.last_seen_at = row.last_seen_at - SESSION_IDLE_TIMEOUT - timedelta(seconds=1)
    db.flush()

    assert client.get("/api/me").status_code == 401


def test_signing_in_again_ends_this_browsers_earlier_session(
    client: TestClient, db: Session
) -> None:
    first = _sign_in(client)
    second = _sign_in(client)  # the browser still sends the first cookie
    assert first != second
    row = db.get(UserSession, sha256_hex(first))
    assert row is not None and row.revoked_at is not None
    client.cookies.clear()
    client.cookies.set(SESSION_COOKIE, second)
    assert client.get("/api/me").status_code == 200


def test_signing_in_elsewhere_leaves_other_browsers_alone(client: TestClient, db: Session) -> None:
    first = _sign_in(client)
    client.cookies.clear()
    _sign_in(client)
    row = db.get(UserSession, sha256_hex(first))
    assert row is not None and row.revoked_at is None


# --- Signing out -------------------------------------------------------------------------------


def test_logout_requires_csrf_token(client: TestClient) -> None:
    _sign_in(client)

    assert client.post("/api/auth/logout").status_code == 403
    assert client.post("/api/auth/logout", headers={"X-CSRF-Token": "wrong"}).status_code == 403
    assert client.get("/api/me").status_code == 200  # still signed in


def test_csrf_token_from_another_session_is_rejected(client: TestClient) -> None:
    _sign_in(client)
    other_token = _csrf(client)
    client.cookies.clear()
    _sign_in(client)

    response = client.post("/api/auth/logout", headers={"X-CSRF-Token": other_token})

    assert response.status_code == 403


def test_logout_revokes_session_server_side(client: TestClient, db: Session) -> None:
    raw = _sign_in(client)
    token = _csrf(client)

    response = client.post("/api/auth/logout", headers={"X-CSRF-Token": token})

    assert response.status_code == 204
    row = db.get(UserSession, sha256_hex(raw))
    assert row is not None and row.revoked_at is not None
    # Even if the old cookie is replayed, it no longer works.
    client.cookies.set(SESSION_COOKIE, raw)
    assert client.get("/api/me").status_code == 401
    actions = db.scalars(select(AuditLogEntry.action).order_by(AuditLogEntry.id)).all()
    assert actions == ["login", "logout"]


def test_last_sign_out_ends_the_token_at_github(client: TestClient, github: FakeGitHub) -> None:
    first = _sign_in(client)
    client.cookies.clear()
    _sign_in(client)
    client.post("/api/auth/logout", headers={"X-CSRF-Token": _csrf(client)})
    assert github.tokens_revoked == []  # the other browser still needs it
    client.cookies.clear()
    client.cookies.set(SESSION_COOKIE, first)
    client.post("/api/auth/logout", headers={"X-CSRF-Token": _csrf(client)})
    assert github.tokens_revoked == [ACCESS_TOKEN]
    assert github.grants_revoked == []  # signing in again asks for no new authorization


def test_sign_out_works_while_github_is_away(client: TestClient, github: FakeGitHub) -> None:
    _sign_in(client)
    token = _csrf(client)
    github.overrides[f"/applications/{CLIENT_ID}/token"] = httpx.Response(503)
    assert client.post("/api/auth/logout", headers={"X-CSRF-Token": token}).status_code == 204
    assert client.get("/api/me").status_code == 401


def test_secure_flag_is_set_by_default(
    auth_settings: Settings, db: Session, github: FakeGitHub
) -> None:
    app = create_app(auth_settings.model_copy(update={"session_cookie_secure": True}))
    app.dependency_overrides[get_db] = lambda: db

    with TestClient(app, base_url="https://testserver", follow_redirects=False) as https:
        response = https.get("/api/auth/github/login")

    assert "Secure" in response.headers["set-cookie"]
