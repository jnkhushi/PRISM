"""Whose review comes next when several customers wait for one worker.

The order is decided by one database query, so nearly everything here needs Postgres. No GitHub
and no Docker: reviews are put into the queue directly.
"""

import threading
import time
import uuid
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from typing import Any, cast

import pytest
from sqlalchemy import Engine, delete, func, select, update
from sqlalchemy.dialects import postgresql
from sqlalchemy.orm import Session, sessionmaker

from prism.core.config import Settings
from prism.db.models import (
    Audit,
    AuditLogEntry,
    GitHubAppStatus,
    Installation,
    Job,
    Repository,
    User,
    Workspace,
    WorkspaceMember,
)
from prism.review.scanners import RecordedScannerRunner
from prism.review.source import load_fixture
from prism.worker import main as worker
from prism.worker.main import RetryLaterError, claim_job, process_job, run_until_idle

LEASE = timedelta(minutes=10)
START = datetime.now(UTC) - timedelta(hours=1)
SAMPLE = "sample-pr-1"


class Queue:
    """Fills the queue and takes reviews from it. Reviews are named, e.g. "a1" for customer A."""

    def __init__(self, db: Session, factory: sessionmaker[Session]) -> None:
        self.db, self.factory = db, factory
        self.count = 0

    def customer(self, name: str) -> Repository:
        self.count += 1
        workspace = Workspace(github_account_id=self.count, login=name, status="ACTIVE")
        self.db.add(workspace)
        self.db.flush()
        install = Installation(
            workspace_id=workspace.id,
            github_installation_id=self.count,
            account_login=name,
            account_type="Organization",
            permissions={},
        )
        self.db.add(install)
        self.db.flush()
        found = Repository(
            installation_id=install.id,
            github_repo_id=self.count,
            full_name=f"{name}/app",
            private=True,
            default_branch="main",
        )
        self.db.add(found)
        self.db.flush()
        return found

    def person(self, login: str, *customers: Repository, status: str = "ACTIVE") -> User:
        self.count += 1
        user = User(github_user_id=self.count, login=login)
        self.db.add(user)
        self.db.flush()
        for customer in customers:
            self.member(user, customer, status)
        return user

    def member(self, user: User, customer: Repository, status: str = "ACTIVE") -> None:
        self.db.add(
            WorkspaceMember(
                workspace_id=self.workspace(customer),
                user_id=user.id,
                role="MEMBER",
                status=status,
                confirmed_at=START,
            )
        )
        self.db.flush()

    def workspace(self, customer: Repository) -> uuid.UUID:
        install = self.db.get(Installation, customer.installation_id)
        assert install is not None and install.workspace_id is not None
        return install.workspace_id

    def add(self, name: str, customer: Repository | None = None, by: User | None = None) -> Job:
        """Queue a review of a customer's repository or, without one, of the sample."""
        self.count += 1
        source = load_fixture(SAMPLE).pr
        audit = Audit(
            requested_by=by.id if by else None,
            workspace_id=self.workspace(customer) if customer else None,
            repository_id=customer.id if customer else None,
            source="GITHUB" if customer else "FIXTURE",
            fixture_id=None if customer else SAMPLE,
            repository="r",
            pr_number=self.count,
            pr_title=name,
            base_sha=source.base_sha,
            head_sha=source.head_sha,
            status="QUEUED",
        )
        self.db.add(audit)
        self.db.flush()
        created = START + timedelta(seconds=self.count)
        job = Job(audit_id=audit.id, workspace_id=audit.workspace_id, created_at=created)
        self.db.add(job)
        self.db.flush()
        return job

    def take(self, name: str = "w") -> tuple[str, uuid.UUID] | None:
        with self.factory() as session:
            job_id = claim_job(session, name, LEASE)
            if job_id is None:
                return None
            title = session.scalar(
                select(Audit.pr_title).join(Job, Job.audit_id == Audit.id).where(Job.id == job_id)
            )
        return str(title), job_id

    def work(self, times: int = 100, state: str = "DONE") -> list[str]:
        """One worker: take a review, end it, take the next. Returns the order."""
        order: list[str] = []
        while len(order) < times and (taken := self.take()):
            order.append(taken[0])
            self.db.execute(update(Job).where(Job.id == taken[1]).values(state=state))
            ended = select(Job.audit_id).where(Job.id == taken[1]).scalar_subquery()
            status = "COMPLETED" if state == "DONE" else "FAILED"
            self.db.execute(
                update(Audit)
                .where(Audit.id == ended)
                .values(status=status)
                .execution_options(synchronize_session=False)
            )
            self.db.commit()
        return order


@pytest.fixture
def queue(db: Session) -> Queue:
    return Queue(
        db,
        sessionmaker(
            bind=db.connection(), join_transaction_mode="create_savepoint", expire_on_commit=False
        ),
    )


# --- Turns ---------------------------------------------------------------------------------------


def test_one_review_does_not_wait_behind_another_customers_many(queue: Queue) -> None:
    a, b = queue.customer("a"), queue.customer("b")
    for number in range(1, 7):
        queue.add(f"a{number}", a)
    queue.add("b1", b)
    assert queue.work() == ["a1", "b1", "a2", "a3", "a4", "a5", "a6"]


def test_customers_take_turns_and_each_ones_reviews_stay_in_order(queue: Queue) -> None:
    a, b, c = (queue.customer(name) for name in "abc")
    for customer, name in ((a, "a"), (b, "b"), (c, "c")):
        for number in range(1, 4):
            queue.add(f"{name}{number}", customer)
    assert queue.work() == ["a1", "b1", "c1", "a2", "b2", "c2", "a3", "b3", "c3"]


def test_a_customer_who_arrives_while_another_is_being_served_is_next(queue: Queue) -> None:
    a, b = queue.customer("a"), queue.customer("b")
    for number in range(1, 5):
        queue.add(f"a{number}", a)
    assert queue.work(times=2) == ["a1", "a2"]  # nobody else waits, so nobody is kept waiting
    queue.add("b1", b)
    queue.add("b2", b)
    assert queue.work() == ["b1", "a3", "b2", "a4"]


def test_a_failed_review_was_a_turn_too(queue: Queue) -> None:
    a, b = queue.customer("a"), queue.customer("b")
    for number in range(1, 4):
        queue.add(f"a{number}", a)
    queue.add("b1", b)
    queue.add("b2", b)
    assert queue.work(state="DEAD") == ["a1", "b1", "a2", "b2", "a3"]


def test_a_retry_neither_jumps_the_queue_nor_loses_its_place(
    queue: Queue, settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The real worker puts the review back; its customer has had a turn all the same."""

    def later(*_: Any) -> None:
        raise RetryLaterError("GitHub is not reachable", START, free=False)

    monkeypatch.setattr(worker, "_review", later)
    a, b = queue.customer("a"), queue.customer("b")
    queue.add("a1", a)
    queue.add("a2", a)
    queue.add("b1", b)
    taken = queue.take()
    assert taken is not None and taken[0] == "a1"
    process_job(queue.factory, taken[1], settings)
    queue.db.expire_all()
    job = queue.db.get(Job, taken[1])
    assert job is not None and (job.state, job.attempts) == ("READY", 1)
    assert queue.work() == ["b1", "a1", "a2"]


# --- Whose review it is --------------------------------------------------------------------------


def test_sample_reviews_use_up_the_turns_of_the_requesters_customer(queue: Queue) -> None:
    a, b = queue.customer("a"), queue.customer("b")
    queue.add("a1", a)
    for number in (2, 3):
        queue.add(f"a{number}", by=queue.person(f"a-person-{number}", a))
    queue.add("b1", b)
    queue.add("b2", b)
    assert queue.work() == ["a1", "b1", "a2", "b2", "a3"]


def test_a_sample_is_never_charged_to_a_workspace_on_a_guess(queue: Queue) -> None:
    """Its requester belongs to A and B, and the request does not say for which it was made."""
    a, b = queue.customer("a"), queue.customer("b")
    both = queue.person("both", a, b)
    queue.add("s1", by=both)
    for customer, name in ((a, "a"), (b, "b")):
        for number in (1, 2):
            queue.add(f"{name}{number}", customer)
    # Neither A nor B lost its turn to the sample, and the person gets no second one either.
    assert queue.work(times=1) == ["s1"]
    queue.add("s2", by=both)
    assert queue.work() == ["a1", "b1", "s2", "a2", "b2"]


def test_a_workspace_that_removed_someone_no_longer_counts_for_them(queue: Queue) -> None:
    a, b = queue.customer("a"), queue.customer("b")
    person = queue.person("person", a)
    queue.member(person, b, status="REMOVED")
    queue.add("a1", a)
    queue.add("s1", by=person)  # so this one can only be for A
    queue.add("b1", b)
    assert queue.work() == ["a1", "b1", "s1"]


def test_the_real_worker_takes_turns_across_its_rounds(queue: Queue, settings: Settings) -> None:
    a = queue.customer("a")
    for number in range(1, 4):
        queue.add(f"a{number}", by=queue.person(f"a-person-{number}", a))
    queue.add("x1", by=queue.person("x"))  # belongs to nobody's workspace

    def work(stop_after: int) -> int:
        stop = threading.Event()
        done: list[int] = []

        def count() -> None:
            done.append(1)
            if len(done) == stop_after:
                stop.set()

        def runner(_: Settings) -> RecordedScannerRunner:
            count()
            return RecordedScannerRunner()

        return run_until_idle(queue.factory, settings, str(uuid.uuid4()), runner, stop=stop)

    assert [work(1), work(1), work(9)] == [1, 1, 2]  # three workers, one after the other
    names = queue.db.scalars(select(Audit.pr_title).order_by(Audit.started_at)).all()
    assert names == ["a1", "x1", "a2", "a3"]
    assert set(queue.db.scalars(select(Job.state))) == {"DONE"}


def test_reviews_without_a_customer_or_requester_are_still_done(queue: Queue) -> None:
    a = queue.customer("a")
    removed = queue.person("removed", a, status="REMOVED")
    queue.add("lost1")  # whoever asked for it deleted their account
    queue.add("lost2")
    queue.add("a1", a)
    queue.add("r1", by=removed)
    queue.add("a2", a)
    assert queue.work() == ["lost1", "a1", "r1", "lost2", "a2"]


def test_a_deleted_customer_leaves_the_queue_working(queue: Queue) -> None:
    a, b = queue.customer("a"), queue.customer("b")
    queue.add("a1", a)
    queue.add("s1", by=queue.person("a-person", a))
    queue.add("b1", b)
    assert queue.work(times=1) == ["a1"]
    queue.db.execute(delete(Workspace).where(Workspace.id == queue.workspace(a)))
    queue.db.commit()
    assert queue.work() == ["s1", "b1"]


# --- Claiming ------------------------------------------------------------------------------------


def test_a_customer_with_a_review_running_waits_for_the_others(queue: Queue) -> None:
    a, b = queue.customer("a"), queue.customer("b")
    queue.add("b0", b)
    assert queue.work() == ["b0"]
    for number in (1, 2):
        queue.add(f"a{number}", a)
    queue.add("b1", b)
    first, second, third = queue.take("w1"), queue.take("w2"), queue.take("w3")
    assert [t and t[0] for t in (first, second, third)] == ["a1", "b1", "a2"]
    assert queue.take("w4") is None  # every lease is alive


def test_a_dead_worker_does_not_hold_its_customer_back(queue: Queue) -> None:
    a, b = queue.customer("a"), queue.customer("b")
    crashed = queue.add("a1", a)
    crashed.state, crashed.attempts = "RUNNING", 1
    crashed.lease_expires_at = START
    for number in range(1, 4):
        queue.add(f"b{number}", b)
    assert queue.work() == ["b1", "a1", "b2", "b3"]


def test_a_review_that_is_put_back_keeps_the_trace_of_its_turn() -> None:
    lease = datetime.now(UTC) + LEASE
    job = Job(state="RUNNING", attempts=1, max_attempts=2, lease_expires_at=lease)
    audit = Audit(status="RUNNING", created_at=datetime.now(UTC))
    worker._requeue(cast(Session, None), job, audit, "try again", None, free=False)
    assert (job.state, job.lease_expires_at, audit.status) == ("READY", lease, "QUEUED")


def test_only_the_queue_entry_is_locked_and_locked_ones_are_skipped() -> None:
    """Without a database: what is asked of it, and in which order."""
    asked: list[str] = []

    class Capture:
        def execute(self, statement: Any) -> None:
            asked.append(str(statement))

        def scalars(self, statement: Any) -> Any:
            asked.append(str(statement.compile(dialect=postgresql.dialect())))
            return self

        def first(self) -> None:
            pass

        def rollback(self) -> None:
            asked.append("rollback")

    assert claim_job(cast(Session, Capture()), "w", LEASE) is None
    waits, chooses, ends = asked
    # The wait is a statement of its own: the next one then sees what other workers committed.
    # It ends with the transaction, so a worker that dies while choosing holds nobody up.
    assert waits.startswith("SELECT pg_advisory_xact_lock(")
    assert chooses.rstrip().endswith("FOR UPDATE OF jobs SKIP LOCKED")
    assert ends == "rollback"


class Committed:
    """Reviews that several connections can see, as several workers would."""

    def __init__(self, engine: Engine, session: Session) -> None:
        self.engine, self.queue = engine, Queue(session, sessionmaker(engine))

    def at_once(self, workers: int) -> list[tuple[str, uuid.UUID]]:
        """Every worker claims one review, all at the same moment."""
        together = threading.Barrier(workers)

        def claim(number: int) -> tuple[str, uuid.UUID] | None:
            together.wait(timeout=10)
            return self.queue.take(f"w{number}")

        with ThreadPoolExecutor(workers) as pool:
            return [t for t in pool.map(claim, range(workers), timeout=30) if t is not None]

    def finish(self, taken: list[tuple[str, uuid.UUID]]) -> None:
        with Session(self.engine) as session:
            session.execute(
                update(Job).where(Job.id.in_([job_id for _, job_id in taken])).values(state="DONE")
            )
            session.commit()


@pytest.fixture
def committed(db_engine: Engine) -> Iterator[Committed]:
    """Empties the tables it filled. Every other test cleans up after itself or never commits."""
    with Session(db_engine) as session:
        newest = session.scalar(select(func.max(AuditLogEntry.id))) or 0
        session.rollback()
        try:
            yield Committed(db_engine, session)
        finally:
            session.rollback()
            # The activity log outlives its workspace, so it does not go with the others.
            session.execute(delete(AuditLogEntry).where(AuditLogEntry.id > newest))
            # The rest goes with them. The note about the App's key belongs to none of them.
            for table in (Audit, Workspace, User, GitHubAppStatus):
                session.execute(delete(table))
            session.commit()


def test_workers_that_choose_at_once_serve_different_customers(committed: Committed) -> None:
    queue = committed.queue
    a, b, c = (queue.customer(name) for name in "abc")
    for number in range(1, 7):
        queue.add(f"a{number}", a)
    for customer, name in ((b, "b"), (c, "c")):
        for number in (1, 2):
            queue.add(f"{name}{number}", customer)
    queue.db.commit()
    rounds = []
    for _ in range(4):
        taken = committed.at_once(3)
        rounds.append(sorted(name for name, _ in taken))
        committed.finish(taken)
    assert rounds == [["a1", "b1", "c1"], ["a2", "b2", "c2"], ["a3", "a4", "a5"], ["a6"]]


def test_a_worker_waits_for_the_choice_of_another(committed: Committed) -> None:
    """The same without luck: the first worker is stopped between its choice and its commit."""
    queue = committed.queue
    a, b = queue.customer("a"), queue.customer("b")
    queue.add("a1", a)
    queue.add("a2", a)
    queue.add("b1", b)
    queue.db.commit()
    chosen, go_on = threading.Event(), threading.Event()

    class Slow(Session):
        def commit(self) -> None:
            chosen.set()
            go_on.wait(timeout=10)
            super().commit()

    slow = Queue(queue.db, sessionmaker(committed.engine, class_=Slow))
    with ThreadPoolExecutor(2) as pool:
        first = pool.submit(slow.take, "w1")
        assert chosen.wait(timeout=10)
        second = pool.submit(queue.take, "w2")
        time.sleep(0.5)
        waited = not second.done()
        go_on.set()
        names = [taken[0] for f in (first, second) if (taken := f.result(timeout=10))]
    assert waited and names == ["a1", "b1"]


def test_a_review_locked_by_something_else_is_skipped_not_waited_for(committed: Committed) -> None:
    """For example while its requester cancels or deletes it."""
    queue = committed.queue
    held = queue.add("s0").id
    for number in range(1, 6):
        queue.add(f"s{number}")
    queue.db.commit()
    with Session(committed.engine) as holder:
        holder.scalars(select(Job).where(Job.id == held).with_for_update()).one()
        taken = committed.at_once(3) + committed.at_once(3)
        assert sorted(name for name, _ in taken) == ["s1", "s2", "s3", "s4", "s5"]  # each once
        holder.rollback()
    last = queue.take()
    assert last is not None and last[1] == held


def test_a_cancelled_review_stays_cancelled_when_its_worker_died(queue: Queue) -> None:
    job = queue.add("a1", queue.customer("a"))
    job.state, job.attempts = "RUNNING", job.max_attempts
    job.lease_expires_at = START
    audit = queue.db.get_one(Audit, job.audit_id)
    audit.status = "CANCELLED"
    queue.db.commit()
    assert queue.take() is None
    queue.db.expire_all()
    assert (job.state, audit.status, audit.failure_reason) == ("DONE", "CANCELLED", None)
