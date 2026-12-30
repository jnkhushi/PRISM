"""Starts the reviews that nobody asked for by hand.

A webhook only noted that a pull request changed (``prism.automatic``). Here the worker asks GitHub
what it looks like now, with a read-only token for that one repository, and queues the commit
GitHub names. The review then takes its turn and counts towards the plan like any other.

Between noticing and queueing lies a call to GitHub, during which no database lock is held. A row
is therefore taken by moving ``due_at`` ahead. If ``due_at`` is different afterwards, a newer push
or another worker has the row, and this answer is thrown away.

Locks are taken in one order: workspace, then this row. Jobs come last and are never waited for,
because others lock a job first and need the workspace afterwards.
"""

import logging
import uuid
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from time import monotonic

import httpx
from sqlalchemy import and_, or_, select, true
from sqlalchemy.dialects.postgresql import distinct_on
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session, sessionmaker

from prism.automatic import RATE_LIMITED, UNREACHABLE, switched_on
from prism.billing.usage import LimitReachedError, count_review, credit_review, take_review
from prism.core.config import Settings
from prism.db.models import (
    Audit,
    AuditLogEntry,
    Installation,
    Job,
    PullUpdate,
    Repository,
    Workspace,
)
from prism.github.app_auth import (
    GitHubAppAuthError,
    end_installation_token,
)
from prism.github.fetch import MAX_CHANGED_FILES
from prism.github.rest import GitHubApiError, GitHubRestClient, PullDetail
from prism.monitoring import SIGN_IN_HELP
from prism.worker.sign_in import installation_token

log = logging.getLogger("prism.worker.automatic")

HOLD = timedelta(minutes=5)  # longer than the calls for one pull request can take
RETRY_DELAY = timedelta(minutes=1)
MAX_ATTEMPTS = 5
GIVE_UP_AFTER = timedelta(hours=6)  # of rate limits
# An outage is nobody's fault here and ends by itself. As long as GitHub keeps missed webhooks.
OUTAGE_GIVE_UP_AFTER = timedelta(days=3)  # also of a private key that GitHub refuses
LONGEST_RETRY_DELAY = timedelta(minutes=15)
# So many customers in a row without an answer, and GitHub itself is the problem.
OUTAGE_SIGNS = 3
MAX_PER_ROUND = 20
# Waiting reviews go on after this long, however slowly GitHub answers about the changed ones.
ROUND_SECONDS = 60.0

QUEUED = "queued"
# Outcomes after which an automatic review that has not begun is no longer wanted.
ENDED = {
    "closed": "the pull request was closed before its review began",
    "draft": "the pull request became a draft before its review began",
}
Key = tuple[uuid.UUID, int]  # repository and pull request number


class _Skip(Exception):  # noqa: N818  (an answer, not an error)
    """No review, and trying again would not change that. ``str()`` is the outcome."""


class _Later(Exception):  # noqa: N818
    def __init__(self, at: datetime | None = None, *, unreachable: bool = False) -> None:
        super().__init__("later")
        # Neither a rate limit, for which ``at`` is set, nor an outage uses up an attempt.
        self.at = at
        self.unreachable = unreachable


def utcnow() -> datetime:
    return datetime.now(UTC)


def report_sign_in_failure(exc: GitHubAppAuthError) -> None:
    """Only the operator can put this right. The error names no key, token or answer of GitHub's."""
    log.error(
        "GitHub App sign-in failed: %s. %s They wait for up to %d days",
        exc,
        SIGN_IN_HELP,
        OUTAGE_GIVE_UP_AFTER.days,
    )


def start_due_reviews(
    factory: sessionmaker[Session],
    settings: Settings,
    http_factory: Callable[[], httpx.Client],
    alive: Callable[[], bool] = lambda: True,
) -> int:
    """Handle one waiting pull request of each customer. Returns how many are settled.

    One each, so that a customer with hundreds of them does not keep the others waiting. Nor does
    one for whose pull requests GitHub gives no answer: that delays only their own.
    ``alive`` is called before each one and says whether to go on. A round also ends after
    ``ROUND_SECONDS``; whoever is left comes first in the next one.
    """
    if not settings.github_app_ready:
        return 0
    with factory() as session:
        keys = _due(session, utcnow())
    settled = unanswered = 0
    started = monotonic()
    for key in keys:
        if monotonic() - started >= ROUND_SECONDS or not alive():
            break
        try:
            settled += _handle(factory, settings, http_factory, key)
            unanswered = 0
        except _Later:
            unanswered += 1
            if unanswered == OUTAGE_SIGNS:
                with factory() as session:
                    _hold_back(session)
                    session.commit()
                break  # each of the others would wait for GitHub, too
        except OperationalError:
            raise  # the database is away, which the worker's main loop handles
        except Exception as exc:
            # Must not stop anyone's reviews. The row is due again once its hold has passed. Only
            # the kind of error is logged, since a message could quote the pull request.
            log.error("a changed pull request could not be handled: %s", type(exc).__name__)
    return settled


def _due(session: Session, now: datetime) -> list[Key]:
    first = (
        select(PullUpdate.repository_id, PullUpdate.pr_number, PullUpdate.due_at)
        .where(PullUpdate.due_at <= now)
        .ext(distinct_on(PullUpdate.workspace_id))
        .order_by(PullUpdate.workspace_id, PullUpdate.due_at)
        .subquery()
    )
    rows = session.execute(
        select(first.c.repository_id, first.c.pr_number)
        .order_by(first.c.due_at)
        .limit(MAX_PER_ROUND)
    )
    return [(repository_id, number) for repository_id, number in rows]


def _handle(
    factory: sessionmaker[Session],
    settings: Settings,
    http_factory: Callable[[], httpx.Client],
    key: Key,
) -> bool:
    """True once this pull request needs nothing more, False if it is tried again later."""
    with factory() as session:
        update = session.scalars(
            select(PullUpdate)
            .where(
                PullUpdate.repository_id == key[0],
                PullUpdate.pr_number == key[1],
                PullUpdate.due_at <= utcnow(),
            )
            .with_for_update(skip_locked=True)
        ).first()
        if update is None:
            return False  # another worker has it, or a new push moved it
        target = _target(session, key[0])
        if target is None:
            _settle(update, "switched-off")
            session.commit()
            return True
        if update.attempts >= MAX_ATTEMPTS:  # the worker stopped every time
            _settle(update, "github-error")
            session.commit()
            return True
        # Time spent in PRISM's own queue, or while no worker ran, is not GitHub's fault.
        now = utcnow()
        if update.attempts == 0 and update.outcome is None:
            update.waiting_since = now
        elif update.due_at is not None:
            update.waiting_since += now - update.due_at
        before = update.outcome
        update.outcome = None
        update.attempts += 1
        held = update.due_at = utcnow() + HOLD
        session.commit()
    problem: _Later | None = None
    skip: str | None = None
    pull: PullDetail | None = None
    try:
        with http_factory() as http:
            pull = _ask_github(factory, settings, http, target, key[1])
    except _Skip as exc:
        skip = str(exc)
    except _Later as exc:
        problem = exc
    with factory() as session:
        needs_workspace = pull is not None or skip in ENDED
        workspace = _lock_workspace(session, key[0]) if needs_workspace else None
        update = session.scalars(
            select(PullUpdate)
            .where(
                PullUpdate.repository_id == key[0],
                PullUpdate.pr_number == key[1],
                PullUpdate.due_at == held,
            )
            .with_for_update()
        ).first()
        if update is None:
            return False
        if problem is not None:
            done = _try_again(update, problem, before)
            if problem.unreachable:
                _hold_back(session, update.workspace_id)
            session.commit()
            if problem.unreachable:
                raise problem
            return done
        if pull is not None:
            skip = _queue(session, workspace, update, pull) if workspace else "switched-off"
        elif skip in ENDED and workspace is not None:
            now = utcnow()
            _give_back(workspace, _cancel_waiting(session, *key, now, ENDED[skip]), now)
        _settle(update, skip or "github-error")
        session.commit()
        log.info("automatic review of a pull request: %s", update.outcome)
        return True


def _settle(update: PullUpdate, outcome: str) -> None:
    update.due_at = None
    update.attempts = 0
    update.outcome = outcome
    update.updated_at = utcnow()


def _try_again(update: PullUpdate, problem: _Later, before: str | None) -> bool:
    """Set the next try, or give up and return True. ``before`` is why it waited until now."""
    now = utcnow()
    waited = now - update.waiting_since
    if problem.unreachable:
        update.attempts -= 1
        give_up = waited > OUTAGE_GIVE_UP_AFTER
        update.outcome = UNREACHABLE
        # As long again as it has lasted, so the tries become rarer by themselves.
        at = now + min(waited, LONGEST_RETRY_DELAY)
    elif problem.at is not None:
        update.attempts -= 1
        # The hours of an outage do not count against the first rate limit after it. If another
        # follows that one, they do.
        give_up = waited > (OUTAGE_GIVE_UP_AFTER if before == UNREACHABLE else GIVE_UP_AFTER)
        update.outcome = RATE_LIMITED
        at = problem.at
    else:
        give_up = update.attempts >= MAX_ATTEMPTS
        at = now + RETRY_DELAY * update.attempts
    if give_up:
        _settle(update, "github-error")
        return True
    # At least a moment ahead, whatever GitHub's clock says.
    update.due_at = max(at, now + RETRY_DELAY)
    return False


def _hold_back(session: Session, workspace_id: uuid.UUID | None = None) -> None:
    """Let the pull requests of one customer, or of all, wait a minute before the next is tried.

    They keep their order, and whoever was just tried comes last. With one time for all, the same
    ones could be tried first every time and the others never. Rows that others have locked are
    left alone, so this waits for nobody.
    """
    # A second later than the row just tried, and for all, another one later than its customer's.
    soon = utcnow() + RETRY_DELAY + timedelta(seconds=2 if workspace_id is None else 1)
    waiting = select(PullUpdate).where(PullUpdate.due_at < soon).order_by(PullUpdate.due_at)
    if workspace_id is not None:
        waiting = waiting.where(PullUpdate.workspace_id == workspace_id)
    for place, update in enumerate(session.scalars(waiting.with_for_update(skip_locked=True))):
        update.due_at = soon + timedelta(microseconds=place)


class _Target:
    def __init__(self, repo: Repository, installation: Installation) -> None:
        self.full_name = repo.full_name
        self.github_repo_id = repo.github_repo_id
        self.github_installation_id = installation.github_installation_id


def _target(session: Session, repository_id: uuid.UUID) -> _Target | None:
    """What to read at GitHub, or None when automatic reviews may not start there any more."""
    row = session.execute(
        select(Repository, Installation)
        .join(Installation, Installation.id == Repository.installation_id)
        .join(Workspace, Workspace.id == Installation.workspace_id)
        .where(Repository.id == repository_id, switched_on())
    ).first()
    return _Target(*row) if row else None


def _ask_github(
    factory: sessionmaker[Session],
    settings: Settings,
    http: httpx.Client,
    target: _Target,
    number: int,
) -> PullDetail:
    try:
        token = installation_token(
            factory, settings, http, target.github_installation_id, target.github_repo_id
        )
        try:
            pull = GitHubRestClient(
                http,
                api_url=settings.github_api_url,
                api_version=settings.github_api_version,
                token=token.token,
            ).get_pull(target.full_name, number)
        finally:
            end_installation_token(
                http,
                token,
                api_url=settings.github_api_url,
                api_version=settings.github_api_version,
            )
    except (GitHubApiError, GitHubAppAuthError) as exc:
        if exc.code == "rate_limited":
            raise _Later(exc.retry_at or utcnow() + RETRY_DELAY) from None
        if exc.code in ("unreachable", "server"):
            raise _Later(unreachable=True) from None
        if exc.code == "credentials" and isinstance(exc, GitHubAppAuthError):
            # Says nothing about the pull request, and concerns every customer, as an outage does.
            report_sign_in_failure(exc)
            raise _Later(unreachable=True) from None
        log.warning("a changed pull request could not be read: %s", exc)
        if exc.code in ("refused", "forbidden", "not_found"):
            raise _Skip("not-readable") from None
        raise _Later from None  # for example an answer that PRISM does not understand
    if pull.base_repo_id not in (None, target.github_repo_id):
        raise _Skip("not-readable")  # another repository took over the name
    if pull.state != "open":
        raise _Skip("closed")
    if pull.draft:
        raise _Skip("draft")
    if pull.changed_files > MAX_CHANGED_FILES:
        raise _Skip("too-large")
    return pull


def _lock_workspace(session: Session, repository_id: uuid.UUID) -> Workspace | None:
    return session.scalars(
        select(Workspace)
        .join(Installation, Installation.workspace_id == Workspace.id)
        .join(Repository, Repository.installation_id == Installation.id)
        .where(Repository.id == repository_id)
        .with_for_update(of=Workspace)
    ).first()


def _queue(session: Session, workspace: Workspace, update: PullUpdate, pull: PullDetail) -> str:
    """Queue a review of exactly this commit. ``workspace`` is locked. Returns the outcome."""
    repository_id = update.repository_id
    target = _target(session, repository_id)  # asked again: GitHub's answer took a moment
    if target is None:
        return "switched-off"
    now = utcnow()
    try:
        # All or nothing: when the newer commit may not be reviewed, the older one keeps its place.
        with session.begin_nested():
            replaced_today = _cancel_outdated(session, repository_id, pull, now)
            # The newer commit takes the place of the older one, also in the daily limit.
            _give_back(workspace, replaced_today, now)
            if _reviewed(session, workspace, update, pull):
                return "already-reviewed"
            take_review(session, workspace, now)
    except LimitReachedError as exc:
        return exc.code
    audit = Audit(
        workspace_id=workspace.id,
        repository_id=repository_id,
        source="GITHUB",
        automatic=True,
        repository=target.full_name,
        pr_number=pull.number,
        pr_title=pull.title,
        base_sha=pull.base_sha,
        head_sha=pull.head_sha,
        status="QUEUED",
    )
    session.add(audit)
    update.reviewed_sha = pull.head_sha
    session.flush()
    count_review(session, workspace.id, audit.id, now)
    session.add(Job(audit_id=audit.id, workspace_id=workspace.id))
    session.add(
        AuditLogEntry(
            action="audit.create",
            outcome="success",
            workspace_id=workspace.id,
            details={
                "audit_id": str(audit.id),
                "repository": target.full_name,
                "pr": str(pull.number),
                "automatic": True,
            },
        )
    )
    return QUEUED


def _reviewed(session: Session, workspace: Workspace, update: PullUpdate, pull: PullDetail) -> bool:
    """Whether this commit had its review, even if someone has deleted that review since."""
    # Only one that PRISM itself gave up may be repeated. A person's cancellation stands, and
    # carries no reason; PRISM's own ones always give one.
    given_up = or_(
        Audit.status == "FAILED",
        and_(Audit.status == "CANCELLED", Audit.failure_reason.is_not(None)),
    )
    earlier = session.scalars(
        select(given_up).where(
            Audit.repository_id == update.repository_id,
            Audit.workspace_id == workspace.id,
            Audit.pr_number == pull.number,
            Audit.head_sha == pull.head_sha,
        )
    ).all()
    if earlier:
        return not all(earlier)
    return update.reviewed_sha == pull.head_sha


def _cancel_outdated(
    session: Session, repository_id: uuid.UUID, pull: PullDetail, now: datetime
) -> int:
    """Drop automatic reviews of older commits. Returns how many were counted today."""
    reason = "a newer push replaced this commit before its review began"
    return _cancel_waiting(session, repository_id, pull.number, now, reason, keep=pull.head_sha)


def _give_back(workspace: Workspace, cancelled_today: int, now: datetime) -> None:
    """``workspace`` is locked."""
    if workspace.usage_day == now.date():
        workspace.usage_count = max(0, workspace.usage_count - cancelled_today)


def _cancel_waiting(
    session: Session,
    repository_id: uuid.UUID,
    number: int,
    now: datetime,
    reason: str,
    *,
    keep: str | None = None,
) -> int:
    """Drop a pull request's automatic reviews that no worker has begun. A person's stay, and so
    do those of the commit ``keep``.

    One that someone is claiming, cancelling or deleting at this moment is left to them. Deleting
    locks the review before its job, so this must wait for neither.

    Returns how many of them were counted today.
    """
    rows = session.execute(
        select(Job, Audit)
        .join(Audit, Audit.id == Job.audit_id)
        .where(
            Audit.repository_id == repository_id,
            Audit.pr_number == number,
            Audit.automatic,
            true() if keep is None else Audit.head_sha != keep,
            Job.state == "READY",
            Job.attempts == 0,
        )
        .with_for_update(of=(Job, Audit), skip_locked=True)
    ).all()
    for job, audit in rows:
        job.state = "DONE"
        audit.status = "CANCELLED"
        audit.failure_reason = reason
        audit.finished_at = now
        credit_review(session, audit.id, now)
    return sum(audit.created_at.astimezone(UTC).date() == now.date() for _, audit in rows)
