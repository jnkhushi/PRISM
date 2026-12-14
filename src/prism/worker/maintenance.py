"""Hourly housekeeping: retention, expired sign-ins, abandoned source files.

Retention is a promise to customers, so it runs in the worker rather than depending on someone
remembering a cron job, and every purge that deletes something is written to the audit log.
"""

import logging
import shutil
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

from sqlalchemy import delete, func, or_, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker

from prism.core.config import Settings
from prism.db.models import (
    AUDIT_TERMINAL,
    Audit,
    AuditLogEntry,
    OAuthLoginState,
    RepoAccess,
    UserSession,
    WorkerHeartbeat,
    Workspace,
)

log = logging.getLogger("prism.worker.maintenance")

FIXTURE_RETENTION = timedelta(days=30)
AUDIT_LOG_RETENTION = timedelta(days=365)
STALE_ACCESS = timedelta(days=30)
ABANDONED_WORKSPACE_SECONDS = 2 * 3600


def purge_expired(session: Session, now: datetime) -> dict[str, int]:
    """Delete what is past its retention time. Returns how many rows of each kind."""
    expired_reviews = (
        select(Audit.id)
        .join(Workspace, Workspace.id == Audit.workspace_id)
        .where(
            Audit.status.in_(AUDIT_TERMINAL),
            Audit.created_at < now - func.make_interval(0, 0, 0, Workspace.retention_days),
        )
    )
    statements = {
        "reviews": delete(Audit).where(Audit.id.in_(expired_reviews)),
        "sample_reviews": delete(Audit).where(
            Audit.source == "FIXTURE",
            or_(Audit.requested_by.is_(None), Audit.created_at < now - FIXTURE_RETENTION),
        ),
        "sessions": delete(UserSession).where(
            or_(UserSession.expires_at < now, UserSession.revoked_at.is_not(None))
        ),
        "login_states": delete(OAuthLoginState).where(OAuthLoginState.expires_at < now),
        # Already useless for access (it expires in minutes); removed so it does not pile up.
        "repo_access": delete(RepoAccess).where(RepoAccess.checked_at < now - STALE_ACCESS),
        "audit_log": delete(AuditLogEntry).where(AuditLogEntry.ts < now - AUDIT_LOG_RETENTION),
        "heartbeats": delete(WorkerHeartbeat).where(
            WorkerHeartbeat.last_seen_at < now - timedelta(days=1)
        ),
    }
    counts = {
        name: int(session.execute(statement).rowcount)  # type: ignore[attr-defined]
        for name, statement in statements.items()
    }
    if counts["reviews"] or counts["sample_reviews"] or counts["audit_log"]:
        session.add(
            AuditLogEntry(action="retention.purge", outcome="success", details=dict(counts))
        )
    return counts


def remove_abandoned_workspaces(root: Path, *, now: float | None = None) -> int:
    """Delete source copies left behind by a worker that was killed mid-scan."""
    if not root.is_dir():
        return 0
    removed = 0
    limit = (now if now is not None else time.time()) - ABANDONED_WORKSPACE_SECONDS
    for item in root.glob("ws-*"):
        if item.is_dir() and not item.is_symlink() and item.stat().st_mtime < limit:
            shutil.rmtree(item, ignore_errors=True)
            removed += 1
    return removed


def run_maintenance(factory: sessionmaker[Session], settings: Settings) -> None:
    """Never raises for a database problem: housekeeping must not stop reviews."""
    try:
        with factory() as session:
            counts = purge_expired(session, datetime.now(UTC))
            session.commit()
        removed = remove_abandoned_workspaces(settings.workspace_dir)
        log.info("maintenance done: %s, %d abandoned workspace(s)", counts, removed)
    except SQLAlchemyError:
        log.exception("maintenance failed; it runs again within the hour")
