"""Account and data controls: sign-ins, export, deletion, disconnecting from GitHub."""

import json
import uuid
from collections.abc import Iterator

import httpx
from fastapi import APIRouter, Request, Response
from fastapi.responses import StreamingResponse
from sqlalchemy import ColumnElement, delete, select
from sqlalchemy.orm import Session

from prism import __version__
from prism.api.audits import ViewerDep
from prism.api.deps import AuthDep, AuthKeysDep, CsrfAuthDep, DbDep, GitHubHttpDep, SettingsDep
from prism.api.github_access import ReauthRequiredError, user_access_token
from prism.api.repos import viewable_repo
from prism.api.schemas import (
    AboutOut,
    DeletedOut,
    DisconnectOut,
    SessionOut,
    SessionsResponse,
)
from prism.api.sessions import (
    SESSION_COOKIE,
    SESSION_IDLE_TIMEOUT,
    AuthKeys,
    record_audit,
    utcnow,
)
from prism.api.workspaces import refuse_if_charging
from prism.billing.service import lock_workspace
from prism.core.config import Settings
from prism.db.models import (
    Audit,
    GitHubUserToken,
    Installation,
    RepoAccess,
    Report,
    Repository,
    Subscription,
    User,
    UserSession,
    WorkspaceMember,
)
from prism.github.rest import GitHubApiError
from prism.github.user_oauth import revoke_grant
from prism.reviews import delete_reviews
from prism.workspaces import owner_count

router = APIRouter(prefix="/api", tags=["account"])


def _ip(request: Request) -> str | None:
    return request.client.host if request.client else None


def _repo_reviews(db: Session, repo: Repository) -> tuple[ColumnElement[bool], ...]:
    """Only this customer's reviews, even if the repository belonged to another before."""
    workspace_id = db.scalar(
        select(Installation.workspace_id).where(Installation.id == repo.installation_id)
    )
    return (Audit.repository_id == repo.id, Audit.workspace_id == workspace_id)


@router.get("/repositories/{repo_id}/export.json")
def export_repository(repo_id: uuid.UUID, viewer: ViewerDep) -> StreamingResponse:
    """Every finished report PRISM keeps for a repository, as one JSON file."""
    db = viewer.db
    repo = viewable_repo(db, viewer.user_id, repo_id, viewer.factory, viewer.settings)
    name = repo.full_name
    ids = db.scalars(
        select(Audit.id)
        .join(Report, Report.audit_id == Audit.id)
        .where(*_repo_reviews(db, repo))
        .order_by(Audit.created_at, Audit.id)
    ).all()

    def body() -> Iterator[str]:
        yield f'{{"repository": {json.dumps(name)}, "reviews": ['
        first = True
        for audit_id in ids:
            report = db.scalar(select(Report.report_json).where(Report.audit_id == audit_id))
            if report is None:  # deleted while the export was running
                continue
            yield ("" if first else ", ") + json.dumps({"id": str(audit_id), "report": report})
            first = False
        yield "]}"

    return StreamingResponse(
        body(),
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="prism-export-{repo_id}.json"'},
    )


@router.delete("/repositories/{repo_id}/reviews", response_model=DeletedOut)
def delete_repository_reviews(
    repo_id: uuid.UUID, request: Request, auth: CsrfAuthDep, viewer: ViewerDep
) -> DeletedOut:
    """Permanently delete every review of a repository. Needs admin permission on GitHub."""
    db = viewer.db
    repo = viewable_repo(
        db, viewer.user_id, repo_id, viewer.factory, viewer.settings, minimum="admin"
    )
    count = delete_reviews(db, *_repo_reviews(db, repo))
    record_audit(
        db,
        "repository.delete_reviews",
        "success",
        actor_user_id=viewer.user_id,
        client_ip=_ip(request),
        details={
            "repository_id": str(repo_id),
            "repository": repo.full_name,
            "reviews": count,
        },
        workspace_id=db.scalar(
            select(Installation.workspace_id).where(Installation.id == repo.installation_id)
        ),
    )
    db.commit()
    return DeletedOut(deleted_reviews=count)


def disconnect_github(
    db: Session, keys: AuthKeys, settings: Settings, http: httpx.Client, user_id: uuid.UUID
) -> bool:
    """Withdraw PRISM's authorization at GitHub, then forget the tokens and cached access."""
    revoked = False
    try:
        token = user_access_token(db, keys, settings, http, user_id, utcnow())
    except ReauthRequiredError, GitHubApiError:
        token = None  # leaving PRISM must work without GitHub, too
    if token is not None and settings.github_app_client_secret is not None:
        revoked = revoke_grant(
            http,
            api_url=settings.github_api_url,
            api_version=settings.github_api_version,
            client_id=settings.github_app_client_id or "",
            client_secret=settings.github_app_client_secret,
            access_token=token,
        )
    db.execute(delete(GitHubUserToken).where(GitHubUserToken.user_id == user_id))
    db.execute(delete(RepoAccess).where(RepoAccess.user_id == user_id))
    db.execute(delete(UserSession).where(UserSession.user_id == user_id))
    return revoked


def _signed_out(response: Response, settings: Settings) -> None:
    response.delete_cookie(
        SESSION_COOKIE, path="/", secure=settings.session_cookie_secure, httponly=True
    )


def _not_the_last_payer(db: Session, user_id: uuid.UUID) -> None:
    """Deleting the only owner of a paid workspace would leave nobody able to cancel it."""
    owned = db.scalars(
        select(WorkspaceMember.workspace_id).where(
            WorkspaceMember.user_id == user_id,
            WorkspaceMember.role == "OWNER",
            WorkspaceMember.status == "ACTIVE",
        )
    ).all()
    for workspace_id in owned:
        lock_workspace(db, workspace_id)
        if owner_count(db, workspace_id) == 1:
            refuse_if_charging(db.get(Subscription, workspace_id, populate_existing=True))


@router.get("/me/sessions", response_model=SessionsResponse)
def list_sessions(auth: AuthDep, db: DbDep) -> SessionsResponse:
    """Where this person is signed in."""
    now = utcnow()
    rows = db.scalars(
        select(UserSession)
        .where(
            UserSession.user_id == auth.user.id,
            UserSession.revoked_at.is_(None),
            UserSession.expires_at > now,
            UserSession.last_seen_at > now - SESSION_IDLE_TIMEOUT,
        )
        .order_by(UserSession.last_seen_at.desc())
    ).all()
    return SessionsResponse(
        items=[
            SessionOut(
                current=row.id_hash == auth.session.id_hash,
                created_at=row.created_at,
                last_seen_at=row.last_seen_at,
            )
            for row in rows
        ]
    )


@router.delete("/me/sessions", status_code=204)
def end_other_sessions(request: Request, auth: CsrfAuthDep, db: DbDep) -> Response:
    """Sign out everywhere except here."""
    db.execute(
        delete(UserSession).where(
            UserSession.user_id == auth.user.id, UserSession.id_hash != auth.session.id_hash
        )
    )
    record_audit(
        db, "session.end_others", "success", actor_user_id=auth.user.id, client_ip=_ip(request)
    )
    db.commit()
    return Response(status_code=204)


@router.get("/about", response_model=AboutOut)
def about(auth: AuthDep, settings: SettingsDep) -> AboutOut:
    return AboutOut(
        version=__version__,
        support_email=settings.support_email,
        reviews_possible=settings.github_reviews_possible,
        terms_url=settings.terms_url,
        privacy_url=settings.privacy_url,
        refund_url=settings.refund_url,
    )


@router.post("/me/disconnect", response_model=DisconnectOut)
def disconnect(
    request: Request,
    response: Response,
    auth: CsrfAuthDep,
    keys: AuthKeysDep,
    settings: SettingsDep,
    db: DbDep,
    http: GitHubHttpDep,
) -> DisconnectOut:
    """Withdraw access at GitHub and sign out everywhere. Team reviews stay."""
    user_id = auth.user.id
    revoked = disconnect_github(db, keys, settings, http, user_id)
    record_audit(
        db,
        "github.disconnect",
        "success",
        actor_user_id=user_id,
        client_ip=_ip(request),
        details={"revoked_at_github": revoked},
    )
    db.commit()
    _signed_out(response, settings)
    return DisconnectOut(revoked_at_github=revoked)


@router.delete("/me", response_model=DisconnectOut)
def delete_account(
    request: Request,
    response: Response,
    auth: CsrfAuthDep,
    keys: AuthKeysDep,
    settings: SettingsDep,
    db: DbDep,
    http: GitHubHttpDep,
) -> DisconnectOut:
    """Delete the person: profile, tokens, sessions, feedback and sample reviews.

    Reviews of team repositories belong to the team. They stay, without this person's name.
    """
    user_id = auth.user.id
    _not_the_last_payer(db, user_id)
    revoked = disconnect_github(db, keys, settings, http, user_id)
    delete_reviews(db, Audit.requested_by == user_id, Audit.source == "FIXTURE")
    db.execute(delete(User).where(User.id == user_id))
    record_audit(
        db,
        "account.delete",
        "success",
        client_ip=_ip(request),
        details={"revoked_at_github": revoked},
    )
    db.commit()
    _signed_out(response, settings)
    return DisconnectOut(revoked_at_github=revoked)
