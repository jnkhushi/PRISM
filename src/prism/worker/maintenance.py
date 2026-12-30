"""Housekeeping: abandoned source files, retention, expired sign-ins, lost webhooks.

Retention is a promise to customers, so it runs in the worker rather than depending on someone
remembering a cron job, and every purge that deletes something is written to the audit log.

Each step stands alone: when one fails, it is logged and the others still run. ``Housekeeping``
decides when. The worker calls it between two reviews and never during one, on its only thread,
so a cycle can neither overlap another nor delay a review that is running.
"""

import logging
import shutil
import stat
import threading
import time
import traceback
from collections import Counter
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from functools import partial
from pathlib import Path
from time import monotonic
from typing import NamedTuple

import httpx
from sqlalchemy import Delete, delete, func, or_, select
from sqlalchemy.exc import DBAPIError, OperationalError, SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker

from prism.automatic import PULL_ACTIONS, switched_on
from prism.billing.service import provider_from_settings, reconcile
from prism.core.config import Settings
from prism.db.models import (
    AUDIT_TERMINAL,
    Audit,
    AuditLogEntry,
    Installation,
    OAuthLoginState,
    PullUpdate,
    RepoAccess,
    Repository,
    UsageRecord,
    UserSession,
    WebhookDelivery,
    WorkerHeartbeat,
    Workspace,
)
from prism.github.app_auth import GitHubAppAuthError
from prism.github.rest import GitHubApiError, GitHubRestClient
from prism.worker.sign_in import SIGN_IN_INTERVAL, SignInCheck, as_app
from prism.workspaces import mark_removed, mark_suspended

log = logging.getLogger("prism.worker.maintenance")

FIXTURE_RETENTION = timedelta(days=30)
AUDIT_LOG_RETENTION = timedelta(days=365)
STALE_ACCESS = timedelta(days=30)
AFTER_UNINSTALL = timedelta(days=30)
USAGE_RETENTION = timedelta(days=400)
PULL_UPDATE_RETENTION = timedelta(days=30)
WEBHOOK_RETENTION = timedelta(days=30)  # longer than anyone retries a delivery

MAINTENANCE_INTERVAL = timedelta(hours=1)
# Source copies are looked for more often. It costs one folder listing and no database query.
SOURCE_INTERVAL = timedelta(minutes=5)
# A scan is stopped at PRISM_SCANNER_TIMEOUT_SECONDS. Starting and stopping its container may take
# up to a minute more; the rest is reserve. Deleting a copy that is still being scanned would be
# worse than keeping it for a while: scanners find nothing in an empty folder.
# ``Settings`` requires the same distance between a scan's time limit and a job's lease.
SOURCE_MARGIN_SECONDS = 120
# GitHub keeps failed webhooks for three days. At most 30 requests to list them (3000 attempts) and
# 50 to repeat some, in one hour.
MISSED_EVENTS_WINDOW = timedelta(days=3)
MISSED_EVENTS_PAGES = 30
MISSED_EVENTS_REPEATED = 50
# After this many installations in a row without an answer, GitHub itself is the problem.
MAX_FAILURES_IN_A_ROW = 3


def _expired(now: datetime) -> dict[str, Delete]:
    """What is past its retention time, by kind."""
    expired_reviews = (
        select(Audit.id)
        .join(Workspace, Workspace.id == Audit.workspace_id)
        .where(
            Audit.status.in_(AUDIT_TERMINAL),
            Audit.created_at < now - func.make_interval(0, 0, 0, Workspace.retention_days),
        )
    )
    return {
        "reviews": delete(Audit).where(Audit.id.in_(expired_reviews)),
        "sample_reviews": delete(Audit).where(
            Audit.source == "FIXTURE",
            Audit.status.in_(AUDIT_TERMINAL),  # a worker may be writing to the others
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
        "pull_updates": delete(PullUpdate).where(
            PullUpdate.updated_at < now - PULL_UPDATE_RETENTION
        ),
        "heartbeats": delete(WorkerHeartbeat).where(
            WorkerHeartbeat.last_seen_at < now - timedelta(days=1)
        ),
    }


def _delete(session: Session, statement: Delete) -> int:
    return int(session.execute(statement).rowcount)  # type: ignore[attr-defined]


def _record(session: Session, counts: dict[str, int]) -> None:
    """Note in the audit log what was deleted, in the same transaction as the deletion."""
    if any(counts.get(k) for k in ("reviews", "sample_reviews", "audit_log", "installations")):
        session.add(
            AuditLogEntry(action="retention.purge", outcome="success", details=dict(counts))
        )


def purge_expired(session: Session, now: datetime) -> dict[str, int]:
    """Delete what is past its retention time, all or nothing. Returns the rows of each kind."""
    counts = {name: _delete(session, statement) for name, statement in _expired(now).items()}
    _record(session, counts)
    return counts


# --- Source copies ------------------------------------------------------------------------------


class Removal(NamedTuple):
    removed: int
    failed: dict[str, str]  # folder name -> kind of error; the folder may still hold code


def remove_abandoned_workspaces(
    root: Path, max_age_seconds: float, *, now: float | None = None
) -> Removal:
    """Delete source copies left behind by a worker that was killed mid-scan.

    Counts a copy as removed only once it is gone. Raises when ``root`` cannot be listed.
    """
    try:
        items = [item for item in root.iterdir() if item.name.startswith("ws-")]
    except FileNotFoundError:  # nothing was ever scanned here
        return Removal(0, {})
    removed, failed = 0, {}
    limit = (now if now is not None else time.time()) - max_age_seconds
    for item in items:
        try:
            info = item.lstat()  # never follows a link
            if not stat.S_ISDIR(info.st_mode) or info.st_mtime >= limit:
                continue
            problem = _remove(item)
        except FileNotFoundError:
            continue  # its own review, or another worker, was faster
        except OSError as exc:
            problem = type(exc).__name__
        if problem:
            failed[item.name] = problem
        else:
            removed += 1
    return Removal(removed, failed)


def _remove(folder: Path) -> str | None:
    """Delete a folder. The kind of error if anything of it is left, else None."""
    errors: list[BaseException] = []
    shutil.rmtree(folder, onexc=lambda _call, _path, exc: errors.append(exc))
    try:
        folder.lstat()
    except FileNotFoundError:
        return None
    return type(errors[0]).__name__ if errors else "still there"


def clean_sources(settings: Settings) -> int:
    """Delete abandoned source copies. Never raises; what could not be deleted is logged.

    The log names PRISM's own folders and the kind of error, never a customer's file.
    """
    max_age = settings.scanner_timeout_seconds + SOURCE_MARGIN_SECONDS
    try:
        result = remove_abandoned_workspaces(settings.workspace_dir, max_age)
    except Exception as exc:
        _report("source copies", exc)
        return 0
    if result.removed:
        log.info("abandoned source copies deleted: %d", result.removed)
    if result.failed:
        log.error(
            "abandoned source copies NOT deleted: %d, tried again in %d minutes: %s",
            len(result.failed),
            SOURCE_INTERVAL.total_seconds() // 60,
            ", ".join(f"{name} ({kind})" for name, kind in sorted(result.failed.items())),
        )
    return result.removed


# --- Installations ------------------------------------------------------------------------------


def check_installations(
    db: Session, settings: Settings, http: httpx.Client, stop: threading.Event | None = None
) -> int:
    """Ask GitHub, as the App, whether each installation still exists. Returns the changes.

    Catches whatever a lost webhook would have said. One that fails does not protect the next: the
    first error is raised only after the others were checked, so that an incomplete check never
    looks complete. A rate limit or a refused key concerns all of them and ends the check at once;
    the next one is an hour later.
    """
    if not settings.github_app_ready:
        return 0
    client = as_app(settings, http)
    changes = in_a_row = 0
    first: Exception | None = None
    known = db.scalars(
        select(Installation.github_installation_id).where(Installation.removed_at.is_(None))
    ).all()
    for github_id in known:
        if stop is not None and stop.is_set():
            break
        try:
            changes += _check_installation(db, client, github_id)
            db.commit()
            in_a_row = 0
        except Exception as exc:
            db.rollback()
            log.warning("installation %d could not be checked: %s", github_id, _explain(exc))
            first = first or exc
            code = exc.code if isinstance(exc, GitHubApiError) else None
            if code in ("rate_limited", "unauthorized"):
                break
            in_a_row = in_a_row + 1 if code in (None, "unreachable", "server") else 0
            if in_a_row == MAX_FAILURES_IN_A_ROW:
                break
    if first is not None:
        raise first
    return changes


def _check_installation(db: Session, client: GitHubRestClient, github_id: int) -> bool:
    now = datetime.now(UTC)
    try:
        suspended_at = client.get_app_installation(github_id)
    except GitHubApiError as exc:
        if exc.code != "not_found":
            raise
        return mark_removed(db, github_id, now)
    return suspended_at is not None and mark_suspended(db, github_id, now)


# --- Missed pull request events ------------------------------------------------------------------


def repeat_missed_events(
    factory: sessionmaker[Session],
    settings: Settings,
    http: httpx.Client,
    stop: threading.Event | None = None,
) -> int:
    """Have GitHub send again the pull request events that never arrived. Returns how many.

    GitHub does not do that by itself. Without it, a pull request that changed while the API was
    down would get no automatic review. Asks GitHub nothing while no repository has them switched
    on. An event that did arrive after all is recognised by its GUID and handled once.

    When there are too many for one hour, those tried least often go first, so events that fail
    every time cannot keep the others waiting.
    """
    if not settings.github_app_ready:
        return 0
    with factory() as session:
        wanted = set(
            session.scalars(
                select(Repository.github_repo_id)
                .join(Installation, Installation.id == Repository.installation_id)
                .join(Workspace, Workspace.id == Installation.workspace_id)
                .where(switched_on())
            ).all()
        )
    if not wanted:
        return 0
    client = as_app(settings, http)
    try:
        attempts, complete = client.list_webhook_attempts(
            utcnow() - MISSED_EVENTS_WINDOW, max_pages=MISSED_EVENTS_PAGES
        )
    except GitHubApiError as exc:
        if exc.code == "not_found":  # the App has no webhook
            return 0
        raise
    if not complete:
        log.warning("too many webhooks to look through; older missed events are not repeated")
    arrived = {a.guid for a in attempts if 200 <= a.status_code < 300}
    missed = {
        a.guid: a.id
        for a in reversed(attempts)  # oldest event first, by its latest attempt
        if a.guid not in arrived
        and a.event == "pull_request"
        and a.action in PULL_ACTIONS
        and a.repository_id in wanted
    }
    tries = Counter(a.guid for a in attempts)
    order = list(missed)
    # GitHub does not count a try that it refused. A different start each hour lets others pass it.
    start = int(utcnow().timestamp() // 3600) * MISSED_EVENTS_REPEATED
    turn = {guid: (place - start) % len(order) for place, guid in enumerate(order)}
    chosen = set(sorted(order, key=lambda g: (tries[g], turn[g]))[:MISSED_EVENTS_REPEATED])
    repeated = 0
    for attempt_id in [missed[guid] for guid in order if guid in chosen]:
        if stop is not None and stop.is_set():
            break
        try:
            client.redeliver_webhook(attempt_id)
            repeated += 1
        except GitHubApiError as exc:
            if exc.code not in ("malformed", "not_found"):
                raise
            log.warning("a missed event could not be repeated: %s", exc)  # too old, for example
    return repeated


# --- One cycle, and when it runs ----------------------------------------------------------------


def run_maintenance(
    factory: sessionmaker[Session],
    settings: Settings,
    http_factory: Callable[[], httpx.Client] = lambda: httpx.Client(follow_redirects=False),
    stop: threading.Event | None = None,
) -> None:
    """Run every step once. Never raises for a failed step: housekeeping must not stop reviews."""
    now = utcnow()
    counts: dict[str, int] = {}

    def purge(name: str, statement: Delete) -> None:
        with factory() as session:
            count = _delete(session, statement)
            _record(session, {name: count})
            session.commit()
        counts[name] = count

    github_away = False

    def installations() -> None:
        nonlocal github_away
        try:
            with http_factory() as http, factory() as session:
                changes = check_installations(session, settings, http, stop)
        except GitHubApiError as exc:
            github_away = exc.code in ("unreachable", "rate_limited", "unauthorized")
            raise
        log.info("installations checked, %d change(s)", changes)

    def missed_events() -> None:
        if github_away:
            return  # it would only wait, too; the events can still be repeated an hour later
        with http_factory() as http:
            repeated = repeat_missed_events(factory, settings, http, stop)
            if repeated:
                log.info("missed pull request events asked for again: %d", repeated)

    def billing() -> None:
        with http_factory() as http:
            provider = provider_from_settings(settings, http)
            if provider is not None:
                with factory() as session:
                    log.info("%d subscription(s) checked", reconcile(session, provider, utcnow()))

    steps: dict[str, Callable[[], None]] = {
        f"deleting old {name}": partial(purge, name, statement)
        for name, statement in _expired(now).items()
    }
    steps |= {
        "installation check": installations,
        "missed events": missed_events,
        "subscription check": billing,
    }
    failed = []
    for name, step in steps.items():
        if stop is not None and stop.is_set():
            log.info("maintenance interrupted: the worker is stopping")
            return
        try:
            step()
        except Exception as exc:
            _report(name, exc)
            failed.append(name)
            if _database_unreachable(exc):
                break  # every other step needs it too, and each would wait for a connection
    if failed:
        log.warning("maintenance incomplete, tried again within the hour: %s", ", ".join(failed))
    log.info("maintenance deleted: %s", counts)


class Housekeeping:
    """Runs what is due. Counted from the end of the last run, so a slow one is never chased."""

    def __init__(
        self,
        factory: sessionmaker[Session],
        settings: Settings,
        stop: threading.Event | None = None,
    ) -> None:
        self._factory, self._settings, self._stop = factory, settings, stop
        self._sign_in = SignInCheck(factory, settings)
        # All are due at once: this worker may replace one that was killed.
        self._sign_in_due = self._sources_due = self._cycle_due = monotonic()

    def run_if_due(self) -> None:
        if monotonic() >= self._sign_in_due:
            try:
                self._sign_in.run()
            except Exception as exc:
                _report("GitHub App sign-in check", exc)
            self._sign_in_due = monotonic() + SIGN_IN_INTERVAL.total_seconds()
        if monotonic() >= self._sources_due:
            clean_sources(self._settings)
            self._sources_due = monotonic() + SOURCE_INTERVAL.total_seconds()
        if monotonic() >= self._cycle_due:
            run_maintenance(self._factory, self._settings, stop=self._stop)
            self._cycle_due = monotonic() + MAINTENANCE_INTERVAL.total_seconds()


def _report(step: str, exc: Exception) -> None:
    log.error("maintenance step failed: %s: %s", step, _explain(exc))


def _explain(exc: Exception) -> str:
    """What went wrong and where. Only messages known to hold no customer data are repeated."""
    text = type(exc).__name__
    if isinstance(exc, (SQLAlchemyError, GitHubApiError, GitHubAppAuthError)):
        text += f": {exc}"  # ``make_engine`` already removed stored values from the first kind
    if frames := traceback.extract_tb(exc.__traceback__):
        text += f" (in {frames[-1].name}, {Path(frames[-1].filename).name}:{frames[-1].lineno})"
    return text


def _database_unreachable(exc: Exception) -> bool:
    """No connection, as opposed to a statement that Postgres refused, which has a code."""
    return isinstance(exc, DBAPIError) and (
        exc.connection_invalidated
        or (isinstance(exc, OperationalError) and getattr(exc.orig, "sqlstate", None) is None)
    )


def utcnow() -> datetime:
    return datetime.now(UTC)
