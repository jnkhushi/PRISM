"""Automatic reviews: which repositories want them, and noting that a pull request changed.

An event is only a hint, so nothing is decided here. ``prism.worker.automatic`` asks GitHub what
the pull request looks like now and queues the review. The API cannot do that: it has no key for
reading a repository without a person.
"""

from datetime import datetime, timedelta

from sqlalchemy import ColumnElement, and_, case, func, null, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from prism.db.models import Installation, PullUpdate, Repository, Workspace

# Several pushes in a row become one review of the last of them.
SETTLE_TIME = timedelta(minutes=2)
# But someone who keeps pushing still gets one this long after the first.
LONGEST_WAIT = timedelta(minutes=10)
PULL_ACTIONS = frozenset({"opened", "synchronize", "reopened", "ready_for_review"})
MAX_PR_NUMBER = 2**31 - 1
# The outcome of a row that still waits. Until ``due_at`` at the earliest, because GitHub said so:
RATE_LIMITED = "rate-limited"
# And because GitHub gave no answer:
UNREACHABLE = "unreachable"


def switched_on() -> ColumnElement[bool]:
    """For a query over Repository, Installation and Workspace: automatic reviews may start."""
    return and_(
        Repository.auto_review_workspace_id == Installation.workspace_id,
        Installation.workspace_id == Workspace.id,
        Installation.removed_at.is_(None),
        Installation.suspended_at.is_(None),
        Workspace.status == "ACTIVE",
    )


def note_pull_update(
    db: Session, github_installation_id: int, github_repo_id: int, number: int, now: datetime
) -> bool:
    """Ask the worker to look at a pull request soon. False if nobody wants automatic reviews.

    A push after the worker's first look starts a new wait: the pushes that follow it are bunched
    again, and it gets the full time before PRISM gives up. It never shortens a rate limit.
    """
    row = db.execute(
        select(Repository.id, Workspace.id)
        .join(Installation, Installation.id == Repository.installation_id)
        .join(Workspace, Workspace.id == Installation.workspace_id)
        .where(
            Repository.github_repo_id == github_repo_id,
            Installation.github_installation_id == github_installation_id,
            switched_on(),
        )
    ).first()
    if row is None or number > MAX_PR_NUMBER:
        return False
    repository_id, workspace_id = row
    soon = now + SETTLE_TIME
    settling = and_(  # waits for more pushes; the worker has not looked yet
        PullUpdate.due_at.is_not(None), PullUpdate.attempts == 0, PullUpdate.outcome.is_(None)
    )
    limited = and_(PullUpdate.outcome == RATE_LIMITED, PullUpdate.due_at > soon)
    db.execute(
        pg_insert(PullUpdate)
        .values(
            repository_id=repository_id,
            pr_number=number,
            workspace_id=workspace_id,
            waiting_since=now,
            due_at=soon,
            attempts=0,
            updated_at=now,
        )
        .on_conflict_do_update(
            index_elements=["repository_id", "pr_number"],
            set_={
                "workspace_id": workspace_id,
                "waiting_since": case((settling, PullUpdate.waiting_since), else_=now),
                "due_at": case(
                    (settling, func.least(soon, PullUpdate.waiting_since + LONGEST_WAIT)),
                    (limited, PullUpdate.due_at),
                    else_=soon,
                ),
                "attempts": 0,
                "outcome": case((limited, RATE_LIMITED), else_=null()),
                # What another customer had reviewed says nothing about this one.
                "reviewed_sha": case(
                    (PullUpdate.workspace_id == workspace_id, PullUpdate.reviewed_sha),
                    else_=null(),
                ),
                "updated_at": now,
            },
        )
    )
    return True
