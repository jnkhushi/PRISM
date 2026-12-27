"""Workspace membership and the life of a GitHub App installation.

Two rules keep this simple:

- **GitHub decides who can read code; a role decides who can manage the workspace.** Joining
  happens when GitHub shows a person one of the workspace's repositories.
- **Bad news may come from anywhere; good news only from asking GitHub.** A webhook or a missing
  installation can take access away at once. Nothing but a fresh answer from GitHub gives it
  back. So a late, repeated or reordered webhook can at worst cause one extra check.

Every change to members or owners happens under a lock on the workspace row.
"""

import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import ColumnElement, Select, delete, func, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from prism.billing.usage import credit_review
from prism.db.models import (
    WORKSPACE_ROLES,
    Audit,
    AuditLogEntry,
    GitHubUserToken,
    Installation,
    Job,
    RepoAccess,
    Repository,
    User,
    UserSession,
    Workspace,
    WorkspaceMember,
)

NEVER = datetime(1970, 1, 1, tzinfo=UTC)


def role_rank(role: str) -> int:
    return WORKSPACE_ROLES.index(role)


def owner_count(db: Session, workspace_id: uuid.UUID) -> int:
    return (
        db.scalar(
            select(func.count())
            .select_from(WorkspaceMember)
            .where(
                WorkspaceMember.workspace_id == workspace_id,
                WorkspaceMember.role == "OWNER",
                WorkspaceMember.status == "ACTIVE",
            )
        )
        or 0
    )


def join(
    db: Session, workspace_id: uuid.UUID, user_id: uuid.UUID, now: datetime, *, may_own: bool
) -> bool:
    """Record that GitHub lets this person into the workspace. False if they were removed.

    ``may_own``: the workspace is for this person's own GitHub account, so it is theirs unless it
    has an owner. Nobody else becomes one without a decision by the operator or an owner: an
    organisation's workspace has no owner until ``prism-admin set-role`` names one.
    """
    db.execute(select(Workspace.id).where(Workspace.id == workspace_id).with_for_update())
    claim = may_own and owner_count(db, workspace_id) == 0
    status = db.execute(
        pg_insert(WorkspaceMember)
        .values(
            workspace_id=workspace_id,
            user_id=user_id,
            role="OWNER" if claim else "MEMBER",
            status="ACTIVE",
            confirmed_at=now,
        )
        .on_conflict_do_update(
            index_elements=["workspace_id", "user_id"], set_={"confirmed_at": now}
        )
        .returning(WorkspaceMember.status)
    ).scalar_one()
    if status != "ACTIVE":
        return False
    if claim:
        db.execute(
            update(WorkspaceMember)
            .where(WorkspaceMember.workspace_id == workspace_id, WorkspaceMember.user_id == user_id)
            .values(role="OWNER")
        )
    return True


def _repositories_of(workspace_id: uuid.UUID) -> Select[uuid.UUID]:
    return (
        select(Repository.id)
        .join(Installation, Installation.id == Repository.installation_id)
        .where(Installation.workspace_id == workspace_id)
    )


def drop_member_access(db: Session, workspace_id: uuid.UUID, user_id: uuid.UUID) -> None:
    db.execute(
        delete(RepoAccess).where(
            RepoAccess.user_id == user_id,
            RepoAccess.repository_id.in_(_repositories_of(workspace_id)),
        )
    )


def recheck_access(db: Session, *where: ColumnElement[bool]) -> None:
    """Stop trusting cached access to these repositories: the next request asks GitHub."""
    repos = select(Repository.id).where(*where)
    db.execute(
        update(RepoAccess).where(RepoAccess.repository_id.in_(repos)).values(checked_at=NEVER)
    )


def _locked_installation(db: Session, github_installation_id: int) -> Installation | None:
    return db.scalars(
        select(Installation)
        .where(Installation.github_installation_id == github_installation_id)
        .with_for_update()
    ).first()


def mark_removed(db: Session, github_installation_id: int, now: datetime) -> bool:
    """The App was uninstalled: end access and cancel waiting reviews. False if not news."""
    install = _locked_installation(db, github_installation_id)
    if install is None or install.removed_at is not None:
        return False
    install.removed_at = now
    repos = select(Repository.id).where(Repository.installation_id == install.id)
    db.execute(delete(RepoAccess).where(RepoAccess.repository_id.in_(repos)))
    waiting = db.execute(
        select(Job, Audit)
        .join(Audit, Audit.id == Job.audit_id)
        .where(Audit.repository_id.in_(repos), Job.state == "READY")
        .with_for_update(of=Job)
    ).all()
    for job, audit in waiting:
        job.state = "DONE"
        audit.status = "CANCELLED"
        audit.current_stage = None
        audit.failure_reason = "the PRISM GitHub App was uninstalled"
        audit.finished_at = now
        credit_review(db, audit.id, now)
    _log(db, "github.uninstalled", install, cancelled_reviews=len(waiting))
    return True


def mark_suspended(db: Session, github_installation_id: int, now: datetime) -> bool:
    install = _locked_installation(db, github_installation_id)
    if install is None or install.suspended_at is not None:
        return False
    install.suspended_at = now
    recheck_access(db, Repository.installation_id == install.id)
    _log(db, "github.suspended", install)
    return True


def recheck_installation(db: Session, github_installation_id: int) -> None:
    install = _locked_installation(db, github_installation_id)
    if install is not None:
        recheck_access(db, Repository.installation_id == install.id)


def _log(db: Session, action: str, install: Installation, **details: Any) -> None:
    db.add(
        AuditLogEntry(
            action=action,
            outcome="success",
            workspace_id=install.workspace_id,
            details={"account": install.account_login, **details},
        )
    )


def sign_out_github_user(db: Session, github_user_id: int) -> uuid.UUID | None:
    """The person withdrew PRISM's authorization on GitHub: forget tokens and sessions."""
    user_id: uuid.UUID | None = db.scalar(
        select(User.id).where(User.github_user_id == github_user_id)
    )
    if user_id is None:
        return None
    db.execute(delete(GitHubUserToken).where(GitHubUserToken.user_id == user_id))
    db.execute(delete(RepoAccess).where(RepoAccess.user_id == user_id))
    db.execute(delete(UserSession).where(UserSession.user_id == user_id))
    return user_id
