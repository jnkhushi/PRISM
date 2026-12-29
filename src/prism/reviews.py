"""Deleting reviews while a worker may be busy with them.

A worker locks the job first and writes to the review afterwards. Deleting a review reaches the
job through its foreign key, which is the other way round, so two could wait for each other. The
functions here take the locks in the worker's order.
"""

from sqlalchemy import ColumnElement, delete, select
from sqlalchemy.orm import Session

from prism.db.models import Audit, Job


def lock_jobs(db: Session, *reviews: ColumnElement[bool]) -> None:
    """Lock the jobs of these reviews until the transaction ends."""
    db.execute(
        select(Job.id)
        .join(Audit, Audit.id == Job.audit_id)
        .where(*reviews)
        .order_by(Job.id)
        .with_for_update(of=Job)
    )


def delete_reviews(db: Session, *reviews: ColumnElement[bool]) -> int:
    """Delete these reviews with their findings and reports. Returns how many there were."""
    lock_jobs(db, *reviews)
    result = db.execute(delete(Audit).where(*reviews))
    return int(result.rowcount)  # type: ignore[attr-defined]
