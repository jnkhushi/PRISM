"""Review worker (TECH_STACK D-01, D-06): a separate process with a Postgres-backed queue.

Jobs are claimed with ``SELECT ... FOR UPDATE SKIP LOCKED`` and held under a lease that is
renewed at every stage. A job whose lease expired is claimed again, up to ``max_attempts``;
after that the audit is FAILED. A worker that lost its lease (it was paused, or the review was
deleted) may not write anything more: every write first checks that the claim is still its own.

Customers take turns: the next job comes from whoever has the fewest reviews running and, among
those, had a turn longest ago. Within one customer the oldest review goes first.
Pull requests are read with a token for one repository, minted per review and never stored.
The worker never talks to an LLM (O3 pending).

    uv run prism-worker          # poll forever
    uv run prism-worker --once   # process every waiting job, then exit
"""

import argparse
import logging
import os
import signal
import socket
import threading
import uuid
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from typing import NamedTuple

import httpx
from pydantic import SecretStr
from sqlalchemy import Select, and_, exists, func, literal, or_, select, text
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session, aliased, sessionmaker

from prism.billing.usage import credit_review
from prism.core.config import Settings, get_settings
from prism.core.logging import configure_logging
from prism.db.engine import make_engine
from prism.db.models import (
    Audit,
    AuditEvent,
    FindingRow,
    Installation,
    Job,
    Report,
    Repository,
    ScannerRunRow,
    WorkerHeartbeat,
    Workspace,
    WorkspaceMember,
)
from prism.github.app_auth import (
    GitHubAppAuthError,
    GitHubAppCredentials,
    InstallationToken,
    create_app_jwt,
    end_installation_token,
    missing_permissions,
)
from prism.github.fetch import fetch_pull_source
from prism.github.rest import GitHubApiError, GitHubRestClient
from prism.review import report
from prism.review.models import ReviewResult, ScannerRun, StageEvent, Toolchain
from prism.review.pipeline import ScannersFailedError, run_review
from prism.review.scanners import DockerScannerRunner, RecordedScannerRunner, ScannerRunner
from prism.review.source import ReviewSource, SourceError, load_fixture
from prism.worker.automatic import (
    LONGEST_RETRY_DELAY,
    OUTAGE_GIVE_UP_AFTER,
    report_sign_in_failure,
    start_due_reviews,
)
from prism.worker.maintenance import Housekeeping
from prism.worker.sign_in import installation_token, note_sign_in

log = logging.getLogger("prism.worker")

RunnerFactory = Callable[[Settings], ScannerRunner]


RETRY_DELAY = timedelta(seconds=30)
MAX_QUEUE_TIME = timedelta(hours=6)
CHOOSING = text("SELECT pg_advisory_xact_lock(hashtextextended('prism:claim-job', 0))")
NOBODY = uuid.UUID(int=0)  # reviews whose customer and requester are both gone share one turn


class LeaseLostError(Exception):
    """Another worker owns the job now, or the review was deleted. Write nothing more."""


class CancelledByUserError(Exception):
    pass


class RetryLaterError(Exception):
    """A temporary GitHub problem. ``at`` is when it makes sense to try again."""

    def __init__(self, reason: str, at: datetime, *, free: bool) -> None:
        super().__init__(reason)
        self.at = at
        self.free = free  # does not use up an attempt (waiting for a rate limit)


class AppSignInError(Exception):
    """PRISM's own key is refused or unusable. No fault of the review, so it waits for a new one."""


def github_http() -> httpx.Client:
    return httpx.Client(follow_redirects=False)


def default_runner(settings: Settings) -> ScannerRunner:
    if settings.scanner_mode == "recorded":
        return RecordedScannerRunner()
    return DockerScannerRunner(
        settings.workspace_dir,
        image=settings.scanner_image,
        timeout_seconds=settings.scanner_timeout_seconds,
    )


def utcnow() -> datetime:
    return datetime.now(UTC)


def _next_job(now: datetime) -> Select[Job]:
    """The runnable job whose turn it is, locked. Jobs that another worker is claiming are skipped.

    A customer's last turn is read from the leases of its jobs. They stay after a job ends, so
    turns survive a restart and hold for all workers, and a retry counts as a turn as well.
    """
    # A sample review names no customer. When its requester belongs to one workspace, it counts for
    # that one. With several, nothing says which of them it was for, and none is charged on a
    # guess: like a person without any, the requester is then a customer of their own.
    other = aliased(WorkspaceMember)
    only_workspace = (
        select(WorkspaceMember.workspace_id)
        .where(
            WorkspaceMember.user_id == Audit.requested_by,
            WorkspaceMember.status == "ACTIVE",
            ~exists().where(
                other.user_id == WorkspaceMember.user_id,
                other.status == "ACTIVE",
                other.workspace_id != WorkspaceMember.workspace_id,
            ),
        )
        .scalar_subquery()
    )
    queue = (
        select(
            Job.id,
            Job.state,
            Job.lease_expires_at,
            func.coalesce(
                Job.workspace_id, only_workspace, Audit.requested_by, literal(NOBODY)
            ).label("customer"),
        )
        .join(Audit, Audit.id == Job.audit_id)
        .cte("queue")
    )
    turns = (
        select(
            queue.c.customer,
            func.max(queue.c.lease_expires_at).label("last"),
            # A job whose worker died is not running, and must not hold its customer back.
            func.count()
            .filter(queue.c.state == "RUNNING", queue.c.lease_expires_at >= now)
            .label("running"),
        )
        .group_by(queue.c.customer)
        .subquery("turns")
    )
    return (
        select(Job)
        .join(queue, queue.c.id == Job.id)
        .join(turns, turns.c.customer == queue.c.customer)
        .where(
            or_(
                and_(
                    Job.state == "READY",
                    or_(Job.not_before.is_(None), Job.not_before <= now),
                ),
                and_(Job.state == "RUNNING", Job.lease_expires_at < now),
            )
        )
        .order_by(turns.c.running, turns.c.last.nulls_first(), Job.created_at, Job.id)
        .limit(1)
        .with_for_update(of=Job, skip_locked=True)
    )


def claim_job(session: Session, worker_id: str, lease: timedelta) -> uuid.UUID | None:
    """Claim the job whose turn it is, or None. Exhausted jobs are failed on the way.

    Workers choose one after the other. Otherwise two that choose at the same moment would not see
    each other's choice, and both could serve the same customer while another waits.
    """
    while True:
        # Held until the commit or rollback below, so for the choice only, never for a review.
        session.execute(CHOOSING)
        now = utcnow()
        job = session.scalars(_next_job(now)).first()
        if job is None:
            session.rollback()
            return None
        if job.attempts >= job.max_attempts:
            cancelled = session.scalar(select(Audit.status).where(Audit.id == job.audit_id))
            if cancelled == "CANCELLED":  # the worker stopped before it noticed
                job.state = "DONE"
            else:
                job.state = "DEAD"
                _fail_audit(session, job.audit_id, "the worker stopped during every attempt")
            session.commit()
            continue
        job.state = "RUNNING"
        job.attempts += 1
        job.lease_owner = worker_id
        job.lease_expires_at = now + lease
        session.commit()
        return job.id


def _fail_audit(session: Session, audit_id: uuid.UUID, reason: str) -> None:
    audit = session.get(Audit, audit_id)
    if audit is not None:
        audit.status = "FAILED"
        audit.failure_reason = reason
        audit.finished_at = utcnow()
        credit_review(session, audit.id, utcnow())  # no report, so it does not count


class _Scanned(NamedTuple):
    runs: tuple[ScannerRun, ...]
    toolchain: Toolchain


def _keep_scanner_runs(session: Session, audit: Audit, outcome: _Scanned) -> None:
    for run in outcome.runs:
        session.add(
            ScannerRunRow(
                audit_id=audit.id,
                tool=run.tool,
                status=run.status.value,
                payload=run.model_dump(mode="json"),
            )
        )
    audit.toolchain = outcome.toolchain.model_dump(mode="json")
    audit.scanner_mode = outcome.toolchain.scanner_mode


def _persist(session: Session, audit: Audit, result: ReviewResult) -> None:
    _keep_scanner_runs(session, audit, _Scanned(result.scanner_runs, result.toolchain))
    for finding in result.findings:
        session.add(
            FindingRow(
                audit_id=audit.id,
                public_id=finding.public_id,
                status=finding.status.value,
                severity=finding.severity.value,
                category=finding.category,
                path=finding.path,
                start_line=finding.start_line,
                introduced=finding.introduced,
                fingerprint=finding.fingerprint,
                payload=finding.model_dump(mode="json"),
            )
        )
    session.add(
        Report(
            audit_id=audit.id,
            report_json=report.to_json(result),
            markdown=report.to_markdown(result),
            manifest=result.manifest.model_dump(mode="json"),
        )
    )
    audit.merge_base_sha = result.pr.merge_base_sha
    audit.status = "PARTIAL" if result.is_partial else "COMPLETED"
    audit.is_partial = result.is_partial
    audit.current_stage = None
    audit.finished_at = utcnow()


class _Claim:
    """This worker's hold on one job. ``session`` refuses to continue once the hold is gone."""

    def __init__(
        self, factory: sessionmaker[Session], job_id: uuid.UUID, attempt: int, lease: timedelta
    ) -> None:
        self._factory = factory
        self._job_id = job_id
        self._attempt = attempt  # rises with every claim, so it identifies this one
        self._lease = lease

    @contextmanager
    def session(self) -> Iterator[tuple[Session, Job, Audit]]:
        with self._factory() as session:
            job = session.scalars(
                select(Job).where(Job.id == self._job_id).with_for_update()
            ).first()
            if job is None or job.state != "RUNNING" or job.attempts != self._attempt:
                raise LeaseLostError
            audit = session.get(Audit, job.audit_id)
            if audit is None:
                raise LeaseLostError
            if audit.status == "CANCELLED":
                job.state = "DONE"
                session.commit()
                raise CancelledByUserError
            yield session, job, audit
            session.commit()

    def renew(self) -> None:
        with self.session() as (_, job, _audit):
            job.lease_expires_at = utcnow() + self._lease


def load_github_source(
    factory: sessionmaker[Session],
    settings: Settings,
    http: httpx.Client,
    audit_id: uuid.UUID,
    on_progress: Callable[[], None],
) -> ReviewSource:
    """Read one pull request at the commits recorded when the review was requested."""
    with factory() as session:
        row = session.execute(
            select(Audit, Repository, Installation, Workspace)
            .join(Repository, Repository.id == Audit.repository_id)
            .join(Installation, Installation.id == Repository.installation_id)
            .join(Workspace, Workspace.id == Audit.workspace_id)
            .where(Audit.id == audit_id)
        ).one_or_none()
        if row is None:
            raise SourceError("the repository is no longer connected to PRISM")
        audit, repo, installation, workspace = row
        # Checked again here: hours can pass between the request and this moment.
        if installation.workspace_id != workspace.id:
            raise SourceError("the repository now belongs to a different GitHub account")
        if workspace.status != "ACTIVE":
            raise SourceError("this workspace is not active")
        if installation.removed_at is not None:
            raise SourceError("the PRISM GitHub App was uninstalled")
        if installation.suspended_at is not None:
            raise SourceError("the PRISM GitHub App is suspended for this account")
        pinned = (audit.base_sha, audit.head_sha)
        full_name, number = repo.full_name, audit.pr_number
        ids = (installation.github_installation_id, repo.github_repo_id)
    if not settings.github_app_ready:
        raise SourceError("the PRISM GitHub App is not configured on this server")
    return _read_pull_request(factory, settings, http, ids, full_name, number, pinned, on_progress)


def _read_pull_request(
    factory: sessionmaker[Session],
    settings: Settings,
    http: httpx.Client,
    ids: tuple[int, int],
    full_name: str,
    number: int,
    pinned: tuple[str, str],
    on_progress: Callable[[], None],
) -> ReviewSource:
    """``ids`` are GitHub's for the installation and the repository, ``pinned`` base and head."""
    try:
        token = installation_token(factory, settings, http, ids[0], ids[1])
    except GitHubAppAuthError as exc:
        raise _token_problem(exc, settings, http, ids[0]) from None
    try:
        client = _github_client(settings, http, token.token)
        pull = client.get_pull(full_name, number)
        if pull.base_repo_id not in (None, ids[1]):
            raise SourceError("another repository now has this name; refresh the repository list")
        # The branch may have moved since. Review exactly what the person asked for.
        pull = pull.model_copy(update={"base_sha": pinned[0], "head_sha": pinned[1]})
        return fetch_pull_source(client, full_name, pull, on_progress=on_progress)
    except GitHubApiError as exc:
        raise _read_problem(exc, token) from None
    finally:
        # Scanning needs no GitHub access, so the token ends before any scanner starts.
        if not end_installation_token(
            http, token, api_url=settings.github_api_url, api_version=settings.github_api_version
        ):
            log.info("an installation token was not ended early; it expires within the hour")


def _github_client(settings: Settings, http: httpx.Client, token: SecretStr) -> GitHubRestClient:
    return GitHubRestClient(
        http,
        api_url=settings.github_api_url,
        api_version=settings.github_api_version,
        token=token,
    )


def _not_reachable() -> RetryLaterError:
    return RetryLaterError("GitHub is not reachable", utcnow() + RETRY_DELAY, free=False)


def _rate_limited(until: datetime | None) -> RetryLaterError:
    at = until or utcnow() + RETRY_DELAY
    return RetryLaterError("GitHub's rate limit was reached", at, free=True)


def _token_problem(
    exc: GitHubAppAuthError, settings: Settings, http: httpx.Client, installation_id: int
) -> SourceError | RetryLaterError | AppSignInError:
    """What to do and say when GitHub gave no usable token."""
    match exc.code:
        case "rate_limited":
            return _rate_limited(exc.retry_at)
        case "unreachable" | "server":
            return _not_reachable()
        case "refused":
            return SourceError(_why_refused(settings, http, installation_id))
        case "permissions":
            log.error("GitHub App token refused by PRISM: %s", exc)
            return SourceError(
                "GitHub gave PRISM other rights than the read-only ones it asked for, so nothing "
                "was read"
            )
        case "credentials":
            report_sign_in_failure(exc)
            return AppSignInError("PRISM could not sign in to GitHub as its App")
        case "malformed":
            log.error("GitHub App sign-in failed: %s", exc)
            return SourceError("GitHub returned data PRISM does not understand")


def _why_refused(settings: Settings, http: httpx.Client, installation_id: int) -> str:
    """GitHub answers a missing permission and a removed repository alike, so ask which it is."""
    unknown = "GitHub no longer lets PRISM read this repository"
    try:
        jwt = create_app_jwt(GitHubAppCredentials.from_settings(settings))
        installation = _github_client(settings, http, SecretStr(jwt)).get_installation(
            installation_id
        )
    except GitHubApiError, GitHubAppAuthError:
        return unknown
    if installation.suspended_at is not None:
        return "the PRISM GitHub App is suspended for this account"
    if missing := missing_permissions(installation.permissions):
        return (
            f"the PRISM GitHub App lacks a permission it needs ({', '.join(missing)}: read). The "
            "account's owner has to accept it in the App's installation settings on GitHub"
        )
    return unknown


def _read_problem(exc: GitHubApiError, token: InstallationToken) -> SourceError | RetryLaterError:
    """What to do and say when a read failed although GitHub gave a token."""
    match exc.code:
        case "rate_limited":
            return _rate_limited(exc.retry_at)
        case "unreachable" | "server":
            return _not_reachable()
        case "unauthorized" if token.is_expired():
            return RetryLaterError("reading the pull request took too long", utcnow(), free=False)
        case "forbidden":
            return SourceError(
                "GitHub refused PRISM permission to read this repository. Its organization may "
                "limit which apps or addresses can read it"
            )
        case "not_found" | "unauthorized":
            return SourceError(
                "GitHub no longer lets PRISM read this repository, or the commit is gone"
            )
    if exc.status_code in (301, 302, 307, 308):
        return SourceError(
            "the repository was renamed or moved; refresh the repository list and start again"
        )
    return SourceError("GitHub returned data PRISM does not understand")


def process_job(
    factory: sessionmaker[Session],
    job_id: uuid.UUID,
    settings: Settings,
    runner_factory: RunnerFactory = default_runner,
    http_factory: Callable[[], httpx.Client] = github_http,
) -> None:
    lease = timedelta(seconds=settings.job_lease_seconds)
    with factory() as session:
        job = session.get(Job, job_id)
        if job is None:
            return
        claim = _Claim(factory, job_id, job.attempts, lease)
        audit_id = job.audit_id
    try:
        try:
            _review(claim, factory, audit_id, settings, runner_factory, http_factory)
        except SourceError as exc:
            with claim.session() as (session, job, _):
                _fail_audit(session, audit_id, str(exc))
                job.state = "DEAD"
        except RetryLaterError as exc:
            with claim.session() as (session, job, audit):
                _requeue(session, job, audit, str(exc), exc.at, free=exc.free)
        except AppSignInError as exc:
            with claim.session() as (session, job, audit):
                # As long again as it has lasted, like the automatic reviews.
                wait = min(max(utcnow() - audit.created_at, RETRY_DELAY), LONGEST_RETRY_DELAY)
                at = utcnow() + wait
                _requeue(session, job, audit, str(exc), at, free=True, longest=OUTAGE_GIVE_UP_AFTER)
        except ScannersFailedError as exc:
            # The customer cannot fix this, so the person running PRISM has to see it.
            log.error("review job %s: no scanner finished (%s)", job_id, exc.statuses)
            with claim.session() as (session, job, audit):
                _requeue(session, job, audit, str(exc), utcnow() + RETRY_DELAY, free=False)
                if job.state == "DEAD":
                    _keep_scanner_runs(session, audit, _Scanned(exc.runs, exc.toolchain))
        except LeaseLostError, CancelledByUserError:
            raise
        except Exception:
            log.exception("review job %s failed", job_id)
            with claim.session() as (session, job, audit):
                _requeue(session, job, audit, "internal error while reviewing", None, free=False)
    except LeaseLostError:
        log.warning("review job %s was taken over or deleted; nothing more was written", job_id)
    except CancelledByUserError:
        log.info("review job %s was cancelled", job_id)


def _requeue(
    session: Session,
    job: Job,
    audit: Audit,
    reason: str,
    at: datetime | None,
    *,
    free: bool,
    longest: timedelta = MAX_QUEUE_TIME,
) -> None:
    """Try again later, or give up once the attempts or the waiting time are used up."""
    if free:
        job.max_attempts += 1
    too_old = utcnow() - audit.created_at > longest
    if job.attempts >= job.max_attempts or too_old:
        job.state = "DEAD"
        _fail_audit(session, audit.id, reason)
        return
    job.state = "READY"  # the lease stays: it shows that this customer had a turn
    job.not_before = at
    audit.status = "QUEUED"
    audit.current_stage = None


def _review(
    claim: _Claim,
    factory: sessionmaker[Session],
    audit_id: uuid.UUID,
    settings: Settings,
    runner_factory: RunnerFactory,
    http_factory: Callable[[], httpx.Client],
) -> None:
    with claim.session() as (_, _job, audit):
        audit.status = "RUNNING"
        audit.started_at = audit.started_at or utcnow()
        kind, fixture_id, head_sha = audit.source, audit.fixture_id, audit.head_sha

    def on_event(event: StageEvent) -> None:
        with claim.session() as (session, job, audit):
            session.add(
                AuditEvent(
                    audit_id=audit_id,
                    ts=datetime.fromisoformat(event.at),
                    stage=event.stage.value,
                    state=event.state,
                    detail=event.detail[:500],
                )
            )
            audit.current_stage = event.stage.value
            job.lease_expires_at = utcnow() + lease_for(settings)

    if kind == "GITHUB":
        with http_factory() as http:
            source = load_github_source(factory, settings, http, audit_id, claim.renew)
    else:
        source = load_fixture(fixture_id or "")
        if source.pr.head_sha != head_sha:
            raise SourceError("the fixture content changed after the review was requested")
    runner = runner_factory(settings)
    if kind == "GITHUB" and runner.mode != "DOCKER":
        # A recording belongs to the fixture. It must never stand in for a real scan.
        raise SourceError("this server cannot run the scanners, so it cannot review this code")
    result = run_review(source, runner, on_event)
    with claim.session() as (session, job, audit):
        _persist(session, audit, result)
        job.state = "DONE"


def lease_for(settings: Settings) -> timedelta:
    return timedelta(seconds=settings.job_lease_seconds)


def run_until_idle(
    factory: sessionmaker[Session],
    settings: Settings,
    worker_id: str,
    runner_factory: RunnerFactory = default_runner,
    http_factory: Callable[[], httpx.Client] = github_http,
    stop: threading.Event | None = None,
    between_reviews: Callable[[], None] | None = None,
) -> int:
    """Process jobs until none is runnable or ``stop`` is set. Returns how many were processed.

    ``between_reviews`` is called after each one, because a busy queue may never run empty.
    """
    done = 0
    lease = lease_for(settings)

    def stopping() -> bool:
        return stop is not None and stop.is_set()

    def alive() -> bool:
        if stopping():
            return False  # a worker that is going away must not look alive
        beat(factory, worker_id)
        return not stopping()  # asked to stop in the meantime

    while alive():
        # Before each review, so that a push is noticed in a busy queue, too.
        settled = start_due_reviews(factory, settings, http_factory, alive)
        if stopping():  # asking GitHub can take minutes
            return done
        with factory() as session:
            job_id = claim_job(session, worker_id, lease)
        if job_id is None:
            if settled:
                continue
            return done
        process_job(factory, job_id, settings, runner_factory, http_factory)
        done += 1
        if between_reviews is not None and (stop is None or not stop.is_set()):
            between_reviews()
    return done


def beat(factory: sessionmaker[Session], worker_id: str) -> None:
    now = utcnow()
    with factory() as session:
        session.execute(
            pg_insert(WorkerHeartbeat)
            .values(worker_id=worker_id, last_seen_at=now)
            .on_conflict_do_update(index_elements=["worker_id"], set_={"last_seen_at": now})
        )
        session.commit()


def _note_unusable_key(settings: Settings, exc: GitHubAppAuthError) -> None:
    """Let the health address say why there is no worker. Does nothing else in the database."""
    try:
        engine = make_engine(settings.database_url.get_secret_value())
        note_sign_in(sessionmaker(engine), exc.problem)
        engine.dispose()
    except Exception as error:
        log.warning("the reason was not saved for the health address: %s", type(error).__name__)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="prism-worker")
    parser.add_argument("--once", action="store_true", help="exit when no job is waiting")
    args = parser.parse_args(argv)
    settings = get_settings()
    configure_logging(settings.log_level, settings.log_format, settings.secret_values())
    if settings.github_app_ready:
        # The API accepts reviews on the strength of this key. Without the check, each one would
        # fail later, with a message that blames GitHub.
        try:
            create_app_jwt(GitHubAppCredentials.from_settings(settings))
        except GitHubAppAuthError as exc:
            log.error("worker not started: %s", exc)
            _note_unusable_key(settings, exc)
            return 1
    engine = make_engine(settings.database_url.get_secret_value(), pool_pre_ping=True)
    factory = sessionmaker(engine, expire_on_commit=False)
    worker_id = f"{socket.gethostname()}-{os.getpid()}"[:64]
    log.info("worker %s started (scanner mode %s)", worker_id, settings.scanner_mode)
    # Finish the current review, then exit. Needed explicitly: as a container's first process,
    # Python would otherwise ignore the stop signal and be killed in the middle of a review.
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    housekeeping = Housekeeping(factory, settings, stop)
    while not stop.is_set():
        housekeeping.run_if_due()
        try:
            processed = run_until_idle(
                factory, settings, worker_id, stop=stop, between_reviews=housekeeping.run_if_due
            )
        except OperationalError:  # the database restarted; a lease protects any lost job
            log.exception("database not reachable; trying again")
            if args.once:
                return 1
            processed = 0
        if args.once:
            log.info("processed %d job(s); exiting", processed)
            return 0
        if processed == 0:
            stop.wait(settings.worker_poll_seconds)
    log.info("worker %s stopped", worker_id)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
