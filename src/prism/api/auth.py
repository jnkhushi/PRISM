"""Sign-in routes (API_DESIGN §2.1): GitHub OAuth with PKCE, ``/api/me``, sign-out.

Every failure during sign-in redirects back to the UI with one fixed error code in
``?login_error=``. Nothing from GitHub or the request is echoed back.
"""

from urllib.parse import urlencode

from fastapi import APIRouter, Depends, Request, Response
from fastapi.responses import RedirectResponse
from sqlalchemy import delete, exists, select

from prism.api.deps import (
    AuthDep,
    AuthKeysDep,
    CsrfAuthDep,
    DbDep,
    GitHubHttpDep,
    SettingsDep,
    limit_sign_in,
)
from prism.api.github_access import stored_access_token
from prism.api.schemas import MeResponse, MeUser
from prism.api.sessions import (
    LOGIN_STATE_TTL,
    SESSION_COOKIE,
    SESSION_MAX_AGE,
    STATE_COOKIE,
    AuthKeys,
    AuthNotConfiguredError,
    consume_login_state,
    create_session,
    csrf_token_for,
    record_audit,
    resolve_session,
    revoke_session,
    start_login,
    store_user_tokens,
    upsert_user,
    utcnow,
)
from prism.core.config import Settings
from prism.core.crypto import equal
from prism.db.access import act_as_user
from prism.db.models import GitHubUserToken, UserSession
from prism.github.user_oauth import (
    GitHubOAuthError,
    build_authorize_url,
    exchange_code,
    fetch_user,
    revoke_token,
)

router = APIRouter(prefix="/api", tags=["auth"])
STATE_COOKIE_PATH = "/api/auth/github"


def _client_ip(request: Request) -> str | None:
    return request.client.host if request.client else None


def _to_ui(settings: Settings, error: str | None = None) -> RedirectResponse:
    url = settings.ui_base_url
    if error:
        url = f"{url}?{urlencode({'login_error': error})}"
    response = RedirectResponse(url, status_code=302)
    response.delete_cookie(STATE_COOKIE, path=STATE_COOKIE_PATH)
    return response


@router.get("/auth/github/login", dependencies=[Depends(limit_sign_in)])
def github_login(settings: SettingsDep, db: DbDep) -> RedirectResponse:
    """Start sign-in: remember a single-use state, then send the browser to GitHub."""
    try:
        AuthKeys.from_settings(settings)
    except AuthNotConfiguredError:
        # A browser navigation, not an API call: go back to the UI with a fixed message.
        return _to_ui(settings, "not_configured")
    state, pkce = start_login(db, utcnow())
    db.commit()
    response = RedirectResponse(
        build_authorize_url(
            github_web_url=settings.github_web_url,
            client_id=settings.github_app_client_id or "",
            redirect_uri=settings.github_oauth_redirect_url,
            state=state,
            code_challenge=pkce.challenge,
        ),
        status_code=302,
    )
    # Binds the sign-in to this browser: the callback must present the same state.
    response.set_cookie(
        STATE_COOKIE,
        state,
        max_age=int(LOGIN_STATE_TTL.total_seconds()),
        path=STATE_COOKIE_PATH,
        httponly=True,
        secure=settings.session_cookie_secure,
        samesite="lax",
    )
    return response


@router.get("/auth/github/callback", dependencies=[Depends(limit_sign_in)])
def github_callback(
    request: Request,
    settings: SettingsDep,
    keys: AuthKeysDep,
    db: DbDep,
    http: GitHubHttpDep,
    code: str | None = None,
    state: str | None = None,
    error: str | None = None,
) -> RedirectResponse:
    """Finish sign-in: check state, exchange the code, create the session."""
    now = utcnow()
    ip = _client_ip(request)

    def fail(reason: str) -> RedirectResponse:
        record_audit(db, "login", "failure", client_ip=ip, details={"reason": reason})
        db.commit()
        return _to_ui(settings, reason)

    cookie_state = request.cookies.get(STATE_COOKIE)
    # Consume the state whatever happens next, so it can never be replayed.
    verifier = consume_login_state(db, state, now) if state else None
    if not state or not cookie_state or not equal(state, cookie_state) or verifier is None:
        return fail("invalid_state")
    if error:
        return fail("denied")
    if not code or len(code) > 512:
        return fail("invalid_request")

    client_secret = settings.github_app_client_secret
    if client_secret is None:  # already checked by AuthKeys; repeated for the type checker
        return fail("not_configured")
    try:
        tokens = exchange_code(
            http,
            github_web_url=settings.github_web_url,
            client_id=settings.github_app_client_id or "",
            client_secret=client_secret,
            code=code,
            redirect_uri=settings.github_oauth_redirect_url,
            code_verifier=verifier,
            now=now,
        )
        github_user = fetch_user(
            http,
            api_url=settings.github_api_url,
            api_version=settings.github_api_version,
            access_token=tokens.access_token,
        )
    except GitHubOAuthError as exc:
        record_audit(db, "login", "failure", client_ip=ip, details={"reason": exc.code})
        db.commit()
        return _to_ui(settings, "github_error")

    # Signing in again replaces this browser's sign-in. Its cookie is about to be overwritten, so
    # the old one would only stay valid for whoever had copied it.
    earlier = resolve_session(db, request.cookies.get(SESSION_COOKIE), now)
    if earlier is not None:
        revoke_session(earlier, now)
    user = upsert_user(db, github_user, now)
    act_as_user(db, user.id)
    store_user_tokens(db, keys.cipher, user, tokens, now)
    raw_session = create_session(db, user.id, now)
    record_audit(db, "login", "success", actor_user_id=user.id, client_ip=ip)
    db.commit()

    response = _to_ui(settings)
    response.set_cookie(
        SESSION_COOKIE,
        raw_session,
        max_age=int(SESSION_MAX_AGE.total_seconds()),
        path="/",
        httponly=True,
        secure=settings.session_cookie_secure,
        samesite="lax",
    )
    return response


@router.get("/me")
def me(auth: AuthDep, keys: AuthKeysDep) -> MeResponse:
    """The signed-in user and the CSRF token to send with state-changing requests."""
    return MeResponse(
        user=MeUser(
            id=str(auth.user.id),
            login=auth.user.login,
            name=auth.user.name,
            avatar_url=auth.user.avatar_url,
        ),
        csrf_token=csrf_token_for(auth.raw_session_id, keys.session_secret),
    )


@router.post("/auth/logout", status_code=204)
def logout(
    request: Request,
    auth: CsrfAuthDep,
    settings: SettingsDep,
    keys: AuthKeysDep,
    db: DbDep,
    http: GitHubHttpDep,
) -> Response:
    """Revoke the current session (FR-AUTH-4). The last one also ends the GitHub token."""
    now = utcnow()
    token = None
    revoke_session(auth.session, now)
    others = exists().where(
        UserSession.user_id == auth.user.id,
        UserSession.id_hash != auth.session.id_hash,
        UserSession.revoked_at.is_(None),
        UserSession.expires_at > now,
    )
    if not db.scalar(select(others)):  # nobody is signed in, so the GitHub token is not needed
        token = stored_access_token(db, keys, auth.user.id)
        db.execute(delete(GitHubUserToken).where(GitHubUserToken.user_id == auth.user.id))
    record_audit(db, "logout", "success", actor_user_id=auth.user.id, client_ip=_client_ip(request))
    db.commit()
    if token is not None and settings.github_app_client_secret is not None:
        # Only after PRISM forgot it. If GitHub does not answer, it still ends within 8 hours.
        revoke_token(
            http,
            api_url=settings.github_api_url,
            api_version=settings.github_api_version,
            client_id=settings.github_app_client_id or "",
            client_secret=settings.github_app_client_secret,
            access_token=token,
        )
    response = Response(status_code=204)
    response.delete_cookie(
        SESSION_COOKIE, path="/", secure=settings.session_cookie_secure, httponly=True
    )
    return response
