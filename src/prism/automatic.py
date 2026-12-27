"""Automatic reviews: which repositories want them, and noting that a pull request changed.

An event is only a hint, so nothing is decided here. ``prism.worker.automatic`` asks GitHub what
the pull request looks like now and queues the review. The API cannot do that: it has no key for
reading a repository without a person.
"""

from datetime import datetime, timedelta

from sqlalchemy import ColumnElement, and_, case, func, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from prism.db.models import Installation, PullUpdate, Repository, Workspace

# Several pushes in a row become one review of the last of them.
SETTLE_TIME = timedelta(minutes=2)
# But someone who keeps pushing still gets one this long after the first.
LONGEST_WAIT = timedelta(minutes=10)
PULL_ACTIONS = frozenset({"opened", "synchronize", "reopened", "ready_for_review"})
MAX_PR_NUMBER = 2**31 - 1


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
    """Ask the worker to look at a pull request soon. False if nobody wants automatic reviews."""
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
    waiting = PullUpdate.due_at.is_not(None)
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
                "waiting_since": case((waiting, PullUpdate.waiting_since), else_=now),
                "due_at": case(
                    (waiting, func.least(soon, PullUpdate.waiting_since + LONGEST_WAIT)),
                    else_=soon,
                ),
                "attempts": 0,
                "outcome": None,
                "updated_at": now,
            },
        )
    )
    return True
