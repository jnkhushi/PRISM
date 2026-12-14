"""Account and data controls: workspaces, export, deletion, disconnecting from GitHub.

A workspace is a GitHub account that installed the App. Users never join one here: GitHub
decides who can read which repository, and PRISM follows it.
"""

import json
import uuid
from collections.abc import Iterator

import httpx
from fastapi import APIRouter, Request, Response
from fastapi.responses import StreamingResponse
from sqlalchemy import ColumnElement, delete, select
from sqlalchemy.orm import Session

from prism.api.audits import ViewerDep
from prism.api.deps import AuthKeysDep, CsrfAuthDep, DbDep, GitHubHttpDep, SettingsDep
from prism.api.github_access import ReauthRequiredError, user_access_token
from prism.api.repos import ensure_fresh, viewable_repo
from prism.api.schemas import DeletedOut, DisconnectOut, WorkspaceOut, WorkspacesResponse
from prism.api.sessions import SESSION_COOKIE, AuthKeys, record_audit, utcnow
from prism.core.config import Settings
from prism.db.models import (
    Audit,
    GitHubUserToken,
    Installation,
    RepoAccess,
    Report,
    Repository,
    User,
    UserSession,
    Workspace,
)
from prism.github.user_oauth import revoke_grant

router = APIRouter(prefix="/api", tags=["account"])


def _ip(request: Request) -> str | None:
    return request.client.host if request.client else None


@router.get("/workspaces", response_model=WorkspacesResponse)
def list_workspaces(viewer: ViewerDep) -> WorkspacesResponse:
    ensure_fresh(viewer.db, viewer.user_id, viewer.factory, viewer.settings, force=False)
    rows = viewer.db.scalars(
        select(Workspace)
        .join(Installation, Installation.workspace_id == Workspace.id)
        .join(Repository, Repository.installation_id == Installation.id)
        .join(RepoAccess, RepoAccess.repository_id == Repository.id)
        .where(RepoAccess.user_id == viewer.user_id)
        .distinct()
        .order_by(Workspace.login)
    ).all()
    today = utcnow().date()
    return WorkspacesResponse(
        items=[
            WorkspaceOut(
                id=str(w.id),
                login=w.login,
                status=w.status,  # type: ignore[arg-type]  # limited by a database check
                daily_review_limit=w.daily_review_limit,
                reviews_used_today=w.usage_count if w.usage_day == today else 0,
                retention_days=w.retention_days,
            )
            for w in rows
        ]
    )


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
    result = db.execute(delete(Audit).where(*_repo_reviews(db, repo)))
    count = int(result.rowcount)  # type: ignore[attr-defined]
    record_audit(
        db,
        "repository.delete_reviews",
        "success",
        actor_user_id=viewer.user_id,
        client_ip=_ip(request),
        details={"repository_id": str(repo_id), "reviews": count},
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
    except ReauthRequiredError:
        token = None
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
    revoked = disconnect_github(db, keys, settings, http, user_id)
    db.execute(delete(Audit).where(Audit.requested_by == user_id, Audit.source == "FIXTURE"))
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
