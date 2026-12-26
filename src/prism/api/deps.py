"""FastAPI dependencies: settings, database session, GitHub HTTP client, current user, CSRF.

Route functions are plain ``def`` (not ``async def``): they use the synchronous SQLAlchemy
session, and FastAPI runs ``def`` routes in a worker thread so the event loop is not blocked.
"""

from collections.abc import Iterator
from dataclasses import dataclass
from typing import Annotated

import httpx
from fastapi import Depends, Request
from sqlalchemy.orm import Session

from prism.api.problems import ProblemError
from prism.api.sessions import (
    SESSION_COOKIE,
    AuthKeys,
    AuthNotConfiguredError,
    csrf_token_for,
    resolve_session,
    utcnow,
)
from prism.core.config import Settings
from prism.core.crypto import equal
from prism.db.access import act_as_user
from prism.db.models import User, UserSession

CSRF_HEADER = "X-CSRF-Token"


def get_settings_dep(request: Request) -> Settings:
    settings: Settings = request.app.state.settings
    return settings


def get_db(request: Request) -> Iterator[Session]:
    with request.app.state.session_factory() as session:
        yield session


def get_github_http() -> Iterator[httpx.Client]:
    # No redirects: an unexpected redirect from GitHub is treated as an error, not followed.
    with httpx.Client(follow_redirects=False) as client:
        yield client


SettingsDep = Annotated[Settings, Depends(get_settings_dep)]
DbDep = Annotated[Session, Depends(get_db)]
GitHubHttpDep = Annotated[httpx.Client, Depends(get_github_http)]


def get_auth_keys(settings: SettingsDep) -> AuthKeys:
    try:
        return AuthKeys.from_settings(settings)
    except AuthNotConfiguredError:
        # The server log gets nothing secret; the client gets a generic message.
        raise ProblemError(503, "auth-not-configured", "Sign-in is not configured") from None


def limit_sign_in(request: Request) -> None:
    """Slow down anyone hammering the sign-in routes, by client address."""
    address = request.client.host if request.client else "unknown"
    if not request.app.state.login_limiter.allow(address):
        raise ProblemError(429, "too-many-requests", "Too many requests", detail="Wait a minute.")


AuthKeysDep = Annotated[AuthKeys, Depends(get_auth_keys)]


@dataclass(frozen=True)
class Authenticated:
    user: User
    session: UserSession
    raw_session_id: str


def current_auth(request: Request, db: DbDep) -> Authenticated:
    raw = request.cookies.get(SESSION_COOKIE)
    session = resolve_session(db, raw, utcnow())
    if session is None or raw is None:
        raise ProblemError(401, "not-authenticated", "Sign in required")
    act_as_user(db, session.user_id)
    user = db.get(User, session.user_id)
    if user is None:
        raise ProblemError(401, "not-authenticated", "Sign in required")
    if not request.app.state.user_limiter.allow(str(user.id)):
        raise ProblemError(429, "too-many-requests", "Too many requests", detail="Wait a minute.")
    db.commit()  # persists a last_seen_at update, if any
    return Authenticated(user=user, session=session, raw_session_id=raw)


AuthDep = Annotated[Authenticated, Depends(current_auth)]


def require_csrf(request: Request, auth: AuthDep, keys: AuthKeysDep) -> Authenticated:
    """For state-changing routes: the X-CSRF-Token header must match this session."""
    sent = request.headers.get(CSRF_HEADER, "")
    expected = csrf_token_for(auth.raw_session_id, keys.session_secret)
    if not sent or not equal(sent, expected):
        raise ProblemError(403, "csrf", "Missing or invalid CSRF token")
    return auth


CsrfAuthDep = Annotated[Authenticated, Depends(require_csrf)]
