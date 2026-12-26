"""Repository authorization (API_DESIGN §1, REQUIREMENTS FR-AUTH-2).

Deterministic rules, no exceptions:

- A user may see a repository only if a ``repo_access`` row links them to it, the row was
  confirmed by GitHub within ``REPO_ACCESS_TTL``, the permission level is high enough, and the
  App installation is neither suspended nor removed.
- Someone an owner removed from the workspace has no access, whatever GitHub says.
- Anything else is a denial. A stale row is reported separately so the caller can re-check
  with GitHub, but it still grants nothing.
- Callers turn every denial into HTTP 404, never 403, so a user cannot discover that a
  repository exists.
"""

import uuid
from datetime import UTC, datetime, timedelta
from enum import StrEnum

from sqlalchemy import ColumnElement, and_, select
from sqlalchemy.orm import InstrumentedAttribute, Session

from prism.db.models import (
    REPO_PERMISSIONS,
    Installation,
    RepoAccess,
    Repository,
    WorkspaceMember,
)

REPO_ACCESS_TTL = timedelta(minutes=10)
# A checked_at further in the future than this is treated as corrupt, not as fresh.
CLOCK_SKEW_ALLOWANCE = timedelta(minutes=1)


class AccessDecision(StrEnum):
    ALLOWED = "allowed"
    NO_ACCESS = "no_access"  # no row, unknown repository, or permission too low
    STALE = "stale"  # row exists but must be re-checked with GitHub first
    INSTALLATION_SUSPENDED = "installation_suspended"


def permission_rank(permission: str) -> int:
    """Position in ``REPO_PERMISSIONS`` (read=0 ... admin=4). Unknown values raise."""
    try:
        return REPO_PERMISSIONS.index(permission)
    except ValueError:
        raise ValueError(f"Unknown repository permission: {permission!r}") from None


def permission_from_github(flags: dict[str, bool]) -> str | None:
    """Map GitHub's repository ``permissions`` flags to the highest level, or None.

    GitHub reports booleans named ``admin``, ``maintain``, ``push``, ``triage`` and ``pull``.
    """
    for flag, level in (
        ("admin", "admin"),
        ("maintain", "maintain"),
        ("push", "write"),
        ("triage", "triage"),
        ("pull", "read"),
    ):
        if flags.get(flag) is True:
            return level
    return None


def active_member_of(
    workspace_id: InstrumentedAttribute[uuid.UUID | None], user_id: uuid.UUID
) -> ColumnElement[bool]:
    """Join condition: this person is in that workspace and was not removed."""
    return and_(
        WorkspaceMember.workspace_id == workspace_id,
        WorkspaceMember.user_id == user_id,
        WorkspaceMember.status == "ACTIVE",
    )


def check_repo_access(
    db: Session,
    user_id: uuid.UUID,
    repository_id: uuid.UUID,
    *,
    minimum: str = "read",
    now: datetime | None = None,
) -> AccessDecision:
    """Decide whether ``user_id`` may act on ``repository_id`` at level ``minimum``."""
    required = permission_rank(minimum)
    now = now or datetime.now(UTC)

    row = db.execute(
        select(RepoAccess.permission, RepoAccess.checked_at, Installation.suspended_at)
        .join(Repository, Repository.id == RepoAccess.repository_id)
        .join(Installation, Installation.id == Repository.installation_id)
        .join(WorkspaceMember, active_member_of(Installation.workspace_id, user_id))
        .where(
            RepoAccess.user_id == user_id,
            RepoAccess.repository_id == repository_id,
            Installation.removed_at.is_(None),
        )
    ).one_or_none()

    if row is None:
        return AccessDecision.NO_ACCESS
    permission, checked_at, suspended_at = row
    if suspended_at is not None:
        return AccessDecision.INSTALLATION_SUSPENDED
    if checked_at > now + CLOCK_SKEW_ALLOWANCE or now - checked_at > REPO_ACCESS_TTL:
        return AccessDecision.STALE
    if permission not in REPO_PERMISSIONS or permission_rank(permission) < required:
        return AccessDecision.NO_ACCESS
    return AccessDecision.ALLOWED


def can_view(
    db: Session, user_id: uuid.UUID, repository_id: uuid.UUID, *, now: datetime | None = None
) -> bool:
    """True only if the user may view the repository right now."""
    return check_repo_access(db, user_id, repository_id, now=now) is AccessDecision.ALLOWED
