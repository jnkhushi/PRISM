"""Workspaces: team, roles, retention, activity and deletion.

``open_workspace`` is the only way to reach a workspace by ID. It wants three things:

- an active membership, and the role the action needs;
- GitHub having confirmed within the last 10 minutes that this person can still read something
  there, so leaving the organisation also ends management rights;
- except when GitHub cannot confirm anything because the App is uninstalled or suspended. Then
  the stored role is enough, or an owner could never cancel a plan or delete the data.

Not a member: 404, as if the workspace did not exist. A member without the role: 403.
"""

import uuid
from typing import Annotated

from fastapi import APIRouter, Path, Request, Response
from sqlalchemy import delete, exists, func, select
from sqlalchemy.orm import Session

from prism.api.audits import Viewer, ViewerDep
from prism.api.authz import REPO_ACCESS_TTL
from prism.api.deps import CsrfAuthDep
from prism.api.problems import ProblemError
from prism.api.repos import ensure_fresh
from prism.api.schemas import (
    ActivityOut,
    ActivityResponse,
    DeletedOut,
    MemberChange,
    MemberOut,
    MembersResponse,
    UsageOut,
    WorkspaceChange,
    WorkspaceDelete,
    WorkspaceOut,
    WorkspacesResponse,
)
from prism.api.sessions import record_audit, utcnow
from prism.billing.service import is_live, lock_workspace
from prism.billing.usage import Entitlement, entitlement
from prism.db.models import (
    Audit,
    AuditLogEntry,
    Installation,
    Subscription,
    User,
    Workspace,
    WorkspaceMember,
)
from prism.reviews import lock_jobs
from prism.workspaces import NEVER, drop_member_access, owner_count, role_rank

router = APIRouter(prefix="/api", tags=["workspaces"])

WorkspaceId = Annotated[uuid.UUID, Path()]
# The parts of an activity record that mean something to a customer.
SHOWN_DETAILS = frozenset(
    "account cancelled_reviews login plan pr repository retention_days reviews role status".split()
)


def _connected(db: Session, workspace_id: uuid.UUID) -> bool:
    """Whether GitHub can still tell PRISM who has access."""
    return bool(
        db.scalar(
            select(
                exists().where(
                    Installation.workspace_id == workspace_id,
                    Installation.removed_at.is_(None),
                    Installation.suspended_at.is_(None),
                )
            )
        )
    )


def _in_good_standing(db: Session, member: WorkspaceMember) -> bool:
    if utcnow() - member.confirmed_at <= REPO_ACCESS_TTL:
        return True
    return not _connected(db, member.workspace_id)


def open_workspace(
    viewer: Viewer, workspace_id: uuid.UUID, minimum: str = "MEMBER"
) -> tuple[Workspace, WorkspaceMember]:
    db = viewer.db
    key = (workspace_id, viewer.user_id)
    member = db.get(WorkspaceMember, key, populate_existing=True)
    if member is not None and not _in_good_standing(db, member):
        ensure_fresh(db, viewer.user_id, viewer.factory, viewer.settings, force=True)
        member = db.get(WorkspaceMember, key, populate_existing=True)
    workspace = db.get(Workspace, workspace_id, populate_existing=True)
    if (
        workspace is None
        or member is None
        or member.status != "ACTIVE"
        or not _in_good_standing(db, member)
    ):
        raise ProblemError(404, "not-found", "Not found")
    if role_rank(member.role) < role_rank(minimum):
        needed = "an owner" if minimum == "OWNER" else "an owner or admin"
        raise ProblemError(403, "role-required", f"Only {needed} of this workspace can do this")
    return workspace, member


def usage_out(allowed: Entitlement) -> UsageOut:
    return UsageOut(
        plan=allowed.plan.id,
        plan_name=allowed.plan.name,
        limit=allowed.limit,
        used=allowed.used,
        remaining=allowed.remaining,
        window_start=allowed.window_start,
        window_end=allowed.window_end,
        payment_overdue=allowed.payment_overdue,
    )


def _workspace_out(db: Session, workspace: Workspace, member: WorkspaceMember) -> WorkspaceOut:
    now = utcnow()
    return WorkspaceOut(
        id=str(workspace.id),
        login=workspace.login,
        status=workspace.status,  # type: ignore[arg-type]  # limited by a database check
        my_role=member.role,  # type: ignore[arg-type]  # limited by a database check
        connected=_connected(db, workspace.id),
        daily_review_limit=workspace.daily_review_limit,
        reviews_used_today=workspace.usage_count if workspace.usage_day == now.date() else 0,
        retention_days=workspace.retention_days,
        usage=usage_out(entitlement(db, workspace, now)),
    )


@router.get("/workspaces", response_model=WorkspacesResponse)
def list_workspaces(viewer: ViewerDep) -> WorkspacesResponse:
    db = viewer.db
    ensure_fresh(db, viewer.user_id, viewer.factory, viewer.settings, force=False)
    rows = db.execute(
        select(Workspace, WorkspaceMember)
        .join(WorkspaceMember, WorkspaceMember.workspace_id == Workspace.id)
        .where(WorkspaceMember.user_id == viewer.user_id, WorkspaceMember.status == "ACTIVE")
        .order_by(Workspace.login)
    ).all()
    return WorkspacesResponse(
        items=[_workspace_out(db, w, m) for w, m in rows if _in_good_standing(db, m)]
    )


def _log(
    viewer: Viewer, request: Request, action: str, workspace_id: uuid.UUID, **details: str
) -> None:
    record_audit(
        viewer.db,
        action,
        "success",
        actor_user_id=viewer.user_id,
        client_ip=request.client.host if request.client else None,
        details=details,
        workspace_id=workspace_id,
    )


@router.patch("/workspaces/{workspace_id}", response_model=WorkspaceOut)
def change_workspace(
    workspace_id: WorkspaceId,
    body: WorkspaceChange,
    request: Request,
    auth: CsrfAuthDep,
    viewer: ViewerDep,
) -> WorkspaceOut:
    """How long finished reviews are kept. Shortening it deletes older ones within the hour."""
    workspace, member = open_workspace(viewer, workspace_id, "ADMIN")
    workspace.retention_days = body.retention_days
    days = str(body.retention_days)
    _log(viewer, request, "workspace.retention", workspace_id, retention_days=days)
    viewer.db.commit()
    return _workspace_out(viewer.db, workspace, member)


@router.delete("/workspaces/{workspace_id}", response_model=DeletedOut)
def delete_workspace(
    workspace_id: WorkspaceId,
    body: WorkspaceDelete,
    request: Request,
    auth: CsrfAuthDep,
    viewer: ViewerDep,
) -> DeletedOut:
    """Erase the workspace: members, repositories, reviews, usage and billing history."""
    db = viewer.db
    workspace, _ = open_workspace(viewer, workspace_id, "OWNER")
    if body.confirm_login.strip().lower() != workspace.login.lower():
        raise ProblemError(422, "confirm-mismatch", "The name does not match this workspace")
    lock_jobs(db, Audit.workspace_id == workspace_id)
    lock_workspace(db, workspace_id)
    refuse_if_charging(db.get(Subscription, workspace_id, populate_existing=True))
    count = db.scalar(select(func.count()).where(Audit.workspace_id == workspace_id)) or 0
    record_audit(
        db,
        "workspace.delete",
        "success",
        actor_user_id=viewer.user_id,
        client_ip=request.client.host if request.client else None,
        details={"reviews": count},
    )
    db.execute(delete(Workspace).where(Workspace.id == workspace_id))
    db.commit()
    return DeletedOut(deleted_reviews=count)


def refuse_if_charging(subscription: Subscription | None) -> None:
    """Deleting PRISM's records must never leave someone paying for nothing."""
    if subscription and is_live(subscription) and not subscription.cancel_at_period_end:
        raise ProblemError(
            409,
            "subscription-active",
            "Cancel the subscription first",
            detail="Otherwise the payment provider would keep charging.",
        )


# --- Team --------------------------------------------------------------------------------------


@router.get("/workspaces/{workspace_id}/members", response_model=MembersResponse)
def list_members(workspace_id: WorkspaceId, viewer: ViewerDep) -> MembersResponse:
    open_workspace(viewer, workspace_id)
    rows = viewer.db.execute(
        select(WorkspaceMember, User.login)
        .join(User, User.id == WorkspaceMember.user_id)
        .where(WorkspaceMember.workspace_id == workspace_id)
        .order_by(WorkspaceMember.status, func.lower(User.login))
    ).all()
    return MembersResponse(items=[_member_out(m, login, viewer.user_id) for m, login in rows])


def _member_out(member: WorkspaceMember, login: str, viewer_id: uuid.UUID) -> MemberOut:
    return MemberOut(
        user_id=str(member.user_id),
        login=login,
        role=member.role,  # type: ignore[arg-type]  # limited by a database check
        removed=member.status == "REMOVED",
        is_me=member.user_id == viewer_id,
        joined_at=member.joined_at,
        confirmed_at=member.confirmed_at,
    )


def _target(
    viewer: Viewer, workspace_id: uuid.UUID, user_id: uuid.UUID
) -> tuple[WorkspaceMember, WorkspaceMember, str]:
    """The acting admin, the person concerned and their login, with the workspace locked."""
    db = viewer.db
    open_workspace(viewer, workspace_id, "ADMIN")
    lock_workspace(db, workspace_id)
    # Read again under the lock: another owner may just have changed either of them.
    me = db.get(WorkspaceMember, (workspace_id, viewer.user_id), populate_existing=True)
    member = db.get(WorkspaceMember, (workspace_id, user_id), populate_existing=True)
    login = db.scalar(select(User.login).where(User.id == user_id))
    if me is None or me.status != "ACTIVE" or me.role == "MEMBER":
        raise ProblemError(403, "role-required", "Your role changed; reload the page")
    if member is None or login is None:
        raise ProblemError(404, "not-found", "Not found")
    if me.role != "OWNER" and member.role != "MEMBER" and member.user_id != me.user_id:
        raise ProblemError(403, "role-required", "Only an owner can change owners and admins")
    return me, member, login


def _keep_an_owner(db: Session, member: WorkspaceMember) -> None:
    if (
        member.role == "OWNER"
        and member.status == "ACTIVE"
        and owner_count(db, member.workspace_id) == 1
    ):
        raise ProblemError(
            409,
            "last-owner",
            "A workspace needs at least one owner",
            detail="Make someone else an owner first.",
        )


@router.patch("/workspaces/{workspace_id}/members/{user_id}", response_model=MemberOut)
def change_member(
    workspace_id: WorkspaceId,
    user_id: uuid.UUID,
    body: MemberChange,
    request: Request,
    auth: CsrfAuthDep,
    viewer: ViewerDep,
) -> MemberOut:
    db = viewer.db
    me, member, login = _target(viewer, workspace_id, user_id)
    if body.role is not None and me.role != "OWNER":
        raise ProblemError(403, "role-required", "Only an owner can change roles")
    if body.role is not None and member.status != "ACTIVE":
        raise ProblemError(409, "member-removed", "Let this person back in first")
    if body.restore and member.status == "REMOVED":
        # Back as an ordinary member, and only once GitHub confirms them again.
        member.status, member.role, member.confirmed_at = "ACTIVE", "MEMBER", NEVER
        _log(viewer, request, "member.restore", workspace_id, login=login)
    if body.role is not None and body.role != member.role:
        _keep_an_owner(db, member)
        member.role = body.role
        _log(viewer, request, "member.role", workspace_id, login=login, role=body.role)
    db.commit()
    return _member_out(member, login, viewer.user_id)


@router.delete("/workspaces/{workspace_id}/members/{user_id}", status_code=204)
def remove_member(
    workspace_id: WorkspaceId,
    user_id: uuid.UUID,
    request: Request,
    auth: CsrfAuthDep,
    viewer: ViewerDep,
) -> Response:
    """Shut someone out of this workspace in PRISM. Their GitHub access is not touched."""
    db = viewer.db
    _, member, login = _target(viewer, workspace_id, user_id)
    _keep_an_owner(db, member)
    if member.status == "ACTIVE":
        member.status, member.role = "REMOVED", "MEMBER"
        drop_member_access(db, workspace_id, user_id)
        _log(viewer, request, "member.remove", workspace_id, login=login)
    db.commit()
    return Response(status_code=204)


# --- Activity ----------------------------------------------------------------------------------


@router.get("/workspaces/{workspace_id}/activity", response_model=ActivityResponse)
def list_activity(workspace_id: WorkspaceId, viewer: ViewerDep) -> ActivityResponse:
    """The latest security-relevant events of this workspace. No addresses, no code."""
    open_workspace(viewer, workspace_id, "ADMIN")
    rows = viewer.db.execute(
        select(AuditLogEntry, User.login)
        .outerjoin(User, User.id == AuditLogEntry.actor_user_id)
        .where(AuditLogEntry.workspace_id == workspace_id)
        .order_by(AuditLogEntry.id.desc())
        .limit(100)
    ).all()
    return ActivityResponse(
        items=[
            ActivityOut(
                at=e.ts,
                action=e.action,
                outcome=e.outcome,
                actor=login,
                details={k: str(v) for k, v in e.details.items() if k in SHOWN_DETAILS},
            )
            for e, login in rows
        ]
    )
