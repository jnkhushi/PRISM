"""One plain answer to "are reviews moving?", for the health endpoint and ``prism-admin check``."""

from datetime import datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from prism.core.config import Settings
from prism.db.access import act_as_system
from prism.db.models import Audit, Job, WorkerHeartbeat

QUEUE_ALERT_AFTER = timedelta(minutes=30)


def queue_status(db: Session, settings: Settings, now: datetime) -> str:
    """ "ok", "no-worker" or "queue-stuck". Says nothing about whose reviews are waiting."""
    act_as_system(db)
    seen = db.scalar(select(func.max(WorkerHeartbeat.last_seen_at)))
    # A worker reports between reviews, so one long review must not look like a failure.
    if seen is None or now - seen > timedelta(seconds=settings.job_lease_seconds + 60):
        return "no-worker"
    waiting_since = db.scalar(
        select(func.min(func.coalesce(Job.not_before, Job.created_at)))
        .join(Audit, Audit.id == Job.audit_id)
        .where(Job.state == "READY")
    )
    if waiting_since is not None and now - waiting_since > QUEUE_ALERT_AFTER:
        return "queue-stuck"
    return "ok"
