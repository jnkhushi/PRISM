"""One plain answer to "are reviews moving?", for the health endpoint and ``prism-admin check``."""

from datetime import datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from prism.core.config import Settings
from prism.db.access import act_as_system
from prism.db.models import Audit, Job, ScannerRunRow, WorkerHeartbeat
from prism.review.models import ScannerStatus

QUEUE_ALERT_AFTER = timedelta(minutes=30)


def queue_status(db: Session, settings: Settings, now: datetime) -> str:
    """ "ok", "no-worker", "queue-stuck" or "scanners-failing", the first that applies.

    Says nothing about whose reviews are waiting or failed.
    """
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
    return "scanners-failing" if _scanners_failing(db) else "ok"


def _scanners_failing(db: Session) -> bool:
    """Whether no scanner worked in the latest review that got as far as scanning.

    The worker keeps scanner results only when a review ends, so one that failed earlier, for
    example because GitHub did not answer, has none and says nothing about the scanners. A scan
    without findings did succeed.
    """
    # The IDs rise with time (UUID version 7), so this needs no search through all reviews.
    latest = (
        select(ScannerRunRow.audit_id).order_by(ScannerRunRow.id.desc()).limit(1).scalar_subquery()
    )
    outcomes = db.scalars(
        select(ScannerRunRow.status).where(ScannerRunRow.audit_id == latest)
    ).all()
    return bool(outcomes) and ScannerStatus.SUCCEEDED not in outcomes
