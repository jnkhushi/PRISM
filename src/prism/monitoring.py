"""Are reviews moving, and does GitHub accept PRISM's key? For the health addresses and
``prism-admin check``."""

from datetime import datetime, timedelta
from typing import Literal, NamedTuple

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from prism.core.config import Settings
from prism.db.access import act_as_system
from prism.db.models import Audit, GitHubAppStatus, Job, ScannerRunRow, WorkerHeartbeat
from prism.review.models import ScannerStatus

QUEUE_ALERT_AFTER = timedelta(minutes=30)
# The worker has GitHub confirm the key this often when no review does. After twice that time
# without news, nobody knows whether it still works.
SIGN_IN_CONFIRMED_EVERY = timedelta(hours=1)
SIGN_IN_KNOWN_FOR = 2 * SIGN_IN_CONFIRMED_EVERY

# Shown at a public address: names what to check, never a value.
SIGN_IN_HELP = (
    "Reviews wait and go on by themselves once it works. Check the App's client ID, that its "
    "private key file exists and the worker may read it, that the matching public key is still "
    "listed in the App's settings on GitHub, and this server's clock."
)
PROBLEMS = {
    "missing": "The GitHub App's client ID or private key file is not set.",
    "unreadable": "The GitHub App's private key file cannot be read.",
    "invalid": "The GitHub App's private key file holds no usable key.",
    "refused": "GitHub refuses the App's key.",
}


class GitHubAppHealth(NamedTuple):
    status: Literal["healthy", "degraded", "unknown"]
    problem: str | None
    message: str
    checked_at: datetime | None


def github_app_health(db: Session, now: datetime) -> GitHubAppHealth:
    """How the worker's latest sign-in as the App went. Reads its note and never asks GitHub."""
    note = db.get(GitHubAppStatus, 1)
    if note is not None and note.state == "FAILED":  # holds until a sign-in works
        what = PROBLEMS.get(note.problem or "", "PRISM cannot sign in to GitHub as its App.")
        return GitHubAppHealth("degraded", note.problem, f"{what} {SIGN_IN_HELP}", note.checked_at)
    if note is None or now - note.checked_at > SIGN_IN_KNOWN_FOR:
        return GitHubAppHealth(
            "unknown",
            None,
            "No worker has confirmed lately that GitHub accepts the App's key. It is checked when "
            "a worker starts and every hour. If this stays, check that a worker runs and reaches "
            "GitHub.",
            note.checked_at if note else None,
        )
    return GitHubAppHealth("healthy", None, "GitHub accepts the App's key.", note.checked_at)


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
