"""Hourly housekeeping: retention, expired sign-ins, abandoned source files.

Retention is a promise to customers, so it runs in the worker rather than depending on someone
remembering a cron job, and every purge that deletes something is written to the audit log.
"""

import logging
import shutil
import time
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
from pydantic import SecretStr
from sqlalchemy import delete, func, or_, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker

from prism.billing.service import provider_from_settings, reconcile
from prism.core.config import Settings
from prism.db.models import (
    AUDIT_TERMINAL,
    Audit,
    AuditLogEntry,
    Installation,
    OAuthLoginState,
    RepoAccess,
    UsageRecord,
    UserSession,
    WebhookDelivery,
    WorkerHeartbeat,
    Workspace,
)
from prism.github.app_auth import GitHubAppAuthError, GitHubAppCredentials, create_app_jwt
from prism.github.rest import GitHubApiError, GitHubRestClient
from prism.workspaces import mark_removed, mark_suspended

log = logging.getLogger("prism.worker.maintenance")

FIXTURE_RETENTION = timedelta(days=30)
AUDIT_LOG_RETENTION = timedelta(days=365)
STALE_ACCESS = timedelta(days=30)
AFTER_UNINSTALL = timedelta(days=30)
USAGE_RETENTION = timedelta(days=400)
WEBHOOK_RETENTION = timedelta(days=30)  # longer than anyone retries a delivery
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
        # The App was uninstalled a month ago and not reinstalled. Reinstalling moves the
        # repositories to the new installation, so whatever is still here is abandoned.
        "installations": delete(Installation).where(
            Installation.removed_at < now - AFTER_UNINSTALL
        ),
        "usage": delete(UsageRecord).where(UsageRecord.at < now - USAGE_RETENTION),
        "webhook_deliveries": delete(WebhookDelivery).where(
            WebhookDelivery.received_at < now - WEBHOOK_RETENTION
        ),
        "heartbeats": delete(WorkerHeartbeat).where(
            WorkerHeartbeat.last_seen_at < now - timedelta(days=1)
        ),
    }
    counts = {
        name: int(session.execute(statement).rowcount)  # type: ignore[attr-defined]
        for name, statement in statements.items()
    }
    if any(counts[k] for k in ("reviews", "sample_reviews", "audit_log", "installations")):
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


def check_installations(db: Session, settings: Settings, http: httpx.Client) -> int:
    """Ask GitHub, as the App, whether each installation still exists. Returns the changes.

    Catches whatever a lost webhook would have said.
    """
    if not settings.github_app_ready:
        return 0
    jwt = create_app_jwt(GitHubAppCredentials.from_settings(settings))
    client = GitHubRestClient(
        http,
        api_url=settings.github_api_url,
        api_version=settings.github_api_version,
        token=SecretStr(jwt),
    )
    changes = 0
    known = db.scalars(
        select(Installation.github_installation_id).where(Installation.removed_at.is_(None))
    ).all()
    for github_id in known:
        now = datetime.now(UTC)
        try:
            suspended_at = client.get_app_installation(github_id)
            changed = suspended_at is not None and mark_suspended(db, github_id, now)
        except GitHubApiError as exc:
            if exc.code != "not_found":
                raise
            changed = mark_removed(db, github_id, now)
        db.commit()
        changes += changed
    return changes


def run_maintenance(
    factory: sessionmaker[Session],
    settings: Settings,
    http_factory: Callable[[], httpx.Client] = lambda: httpx.Client(follow_redirects=False),
) -> None:
    """Never raises for a database or network problem: housekeeping must not stop reviews."""
    try:
        with factory() as session:
            counts = purge_expired(session, datetime.now(UTC))
            session.commit()
        removed = remove_abandoned_workspaces(settings.workspace_dir)
        log.info("maintenance done: %s, %d abandoned workspace(s)", counts, removed)
        with http_factory() as http:
            with factory() as session:
                try:
                    changes = check_installations(session, settings, http)
                    log.info("installations checked, %d change(s)", changes)
                except (GitHubApiError, GitHubAppAuthError) as exc:
                    log.warning("installation check stopped: %s", exc)
            billing = provider_from_settings(settings, http)
            if billing is not None:
                with factory() as session:
                    log.info("%d subscription(s) checked", reconcile(session, billing, utcnow()))
    except SQLAlchemyError:
        log.exception("maintenance failed; it runs again within the hour")


def utcnow() -> datetime:
    return datetime.now(UTC)
