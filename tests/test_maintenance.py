"""The worker's housekeeping: what it deletes, what a failure does to the rest, and when it runs.

No database, network or Docker: ``Rows`` stands in for the few database calls housekeeping makes.
The deletions themselves run against Postgres in test_github_reviews.py and test_workspaces.py.
"""

import logging
import os
import shutil
import threading
import time
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import TracebackType
from typing import Any, cast

import httpx
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from github_fake import FakeGitHub
from sqlalchemy.exc import OperationalError, ProgrammingError
from sqlalchemy.orm import Session, sessionmaker

from prism.core.config import Settings
from prism.github.rest import GitHubApiError
from prism.worker import main as worker
from prism.worker import maintenance

MINUTE = 60
KINDS = {
    "audits",
    "sessions",
    "oauth_login_states",
    "repo_access",
    "audit_log",
    "installations",
    "usage_records",
    "pull_updates",
    "webhook_deliveries",
    "worker_heartbeats",
}


class Rows:
    """Session factory and session in one. Notes what was asked of the database."""

    def __init__(self, installations: tuple[int, ...] = ()) -> None:
        self.installations = installations
        self.deleted: list[str] = []
        self.failing: dict[str, Exception] = {}
        self.rollbacks = 0
        self.opened = 0

    def __call__(self) -> Rows:
        self.opened += 1
        return self

    def __enter__(self) -> Rows:
        return self

    def __exit__(
        self, kind: type[BaseException] | None, exc: BaseException | None, tb: TracebackType | None
    ) -> None:
        pass

    def execute(self, statement: Any) -> Any:
        table = statement.table.name
        if table in self.failing:
            raise self.failing[table]
        self.deleted.append(table)

        class Result:
            rowcount = 0

        return Result()

    def scalars(self, _statement: Any) -> Any:
        found = list(self.installations)

        class Result:
            def all(self) -> list[int]:
                return found

        return Result()

    def get(self, _model: type, _id: int) -> None:
        return None

    def add(self, row: Any) -> None:
        pass

    def commit(self) -> None:
        pass

    def rollback(self) -> None:
        self.rollbacks += 1


@pytest.fixture(scope="module")
def key_file(tmp_path_factory: pytest.TempPathFactory) -> Path:
    path = tmp_path_factory.mktemp("app") / "app.pem"
    path.write_bytes(
        rsa.generate_private_key(public_exponent=65537, key_size=2048).private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return path


@pytest.fixture
def here(settings: Settings, tmp_path: Path) -> Settings:
    """Settings whose source copies live in this test's own folder. No GitHub App, no billing."""
    return settings.model_copy(update={"workspace_dir": tmp_path / "copies"})


@pytest.fixture
def app(here: Settings, key_file: Path) -> Settings:
    return here.model_copy(
        update={"github_app_client_id": "Iv23liTest", "github_app_private_key_file": key_file}
    )


def source_copy(settings: Settings, name: str, age: float) -> Path:
    folder = settings.workspace_dir / name
    (folder / "src").mkdir(parents=True)
    (folder / "src" / "customer_file.py").write_text("MARKER_SOURCE = 1\n", encoding="utf-8")
    then = time.time() - age
    os.utime(folder, (then, then))
    return folder


def maintain(rows: Rows, settings: Settings, gh: FakeGitHub | None = None, **more: Any) -> None:
    handler = (gh or FakeGitHub()).handler
    maintenance.run_maintenance(
        cast("sessionmaker[Session]", rows),
        settings,
        lambda: httpx.Client(transport=httpx.MockTransport(handler)),
        **more,
    )


def run_worker(
    monkeypatch: pytest.MonkeyPatch, settings: Settings, args: list[str], rows: Rows | None = None
) -> int:
    """The real ``main`` with its settings, database and signal handling replaced."""
    monkeypatch.setattr(worker, "get_settings", lambda: settings)
    monkeypatch.setattr(worker, "configure_logging", lambda *_: None)
    monkeypatch.setattr(worker, "make_engine", lambda *_, **__: None)
    monkeypatch.setattr(worker, "sessionmaker", lambda *_, **__: rows or Rows())
    monkeypatch.setattr(worker.signal, "signal", lambda *_: None)
    return worker.main(args)


# --- Source copies left by a worker that was killed ---------------------------------------------


def test_an_expired_copy_goes_and_one_in_use_stays(here: Settings) -> None:
    """The longest scan is over after the time limit and the margin, never earlier."""
    limit = here.scanner_timeout_seconds + maintenance.SOURCE_MARGIN_SECONDS
    old = source_copy(here, "ws-old", limit + 5)
    used = source_copy(here, "ws-used", limit - 5)
    other = source_copy(here, "keep", 10 * limit)
    assert maintenance.clean_sources(here) == 1
    assert not old.exists() and used.exists() and other.exists()


def test_a_longer_scan_limit_protects_its_copies_longer(here: Settings) -> None:
    slow = here.model_copy(update={"scanner_timeout_seconds": 1800})
    copy = source_copy(slow, "ws-slow", 1800)
    assert maintenance.clean_sources(slow) == 0
    assert copy.exists()


def test_cleaning_again_or_without_a_folder_is_harmless(
    here: Settings, caplog: pytest.LogCaptureFixture
) -> None:
    assert maintenance.clean_sources(here) == 0  # nothing was ever reviewed on this server
    source_copy(here, "ws-old", 3600)
    assert [maintenance.clean_sources(here) for _ in range(3)] == [1, 0, 0]
    assert not [r for r in caplog.records if r.levelno >= logging.WARNING]


def test_a_copy_that_cannot_be_deleted_is_reported_and_tried_again(
    here: Settings, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    stuck = source_copy(here, "ws-stuck", 3600)
    free = source_copy(here, "ws-free", 3600)
    rmtree = shutil.rmtree

    def refuse(path: Path, ignore_errors: bool = False, *, onexc: Any = None) -> None:
        if path != stuck:
            rmtree(path, ignore_errors, onexc=onexc)
        elif not ignore_errors:
            onexc(os.unlink, str(path), PermissionError(13, "denied", "customer_file.py"))

    with monkeypatch.context() as patch, caplog.at_level(logging.INFO):
        patch.setattr(shutil, "rmtree", refuse)
        assert maintenance.clean_sources(here) == 1  # the stuck one is not counted
    assert stuck.exists() and not free.exists()
    (error,) = [r for r in caplog.records if r.levelno == logging.ERROR]
    assert "ws-stuck" in error.getMessage() and "PermissionError" in error.getMessage()
    assert "customer_file" not in caplog.text and "MARKER_SOURCE" not in caplog.text
    assert maintenance.clean_sources(here) == 1
    assert not stuck.exists()


def test_a_folder_that_cannot_be_read_is_not_called_empty(
    here: Settings, caplog: pytest.LogCaptureFixture
) -> None:
    here.workspace_dir.write_text("a file where the folder should be", encoding="utf-8")
    assert maintenance.clean_sources(here) == 0
    assert any(r.levelno == logging.ERROR for r in caplog.records)


def test_a_restarted_worker_deletes_what_the_killed_one_left(
    here: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    left = source_copy(here, "ws-left", 20 * MINUTE)
    monkeypatch.setattr(worker, "run_until_idle", lambda *_, **__: 0)
    assert run_worker(monkeypatch, here, ["--once"]) == 0
    assert not left.exists()


# --- One failure must not stop the rest -----------------------------------------------------------


@pytest.mark.parametrize("table", sorted(KINDS))
def test_a_failed_deletion_does_not_stop_the_others(
    here: Settings, caplog: pytest.LogCaptureFixture, table: str
) -> None:
    rows = Rows()
    rows.failing[table] = ProgrammingError("DELETE", {}, Exception("broken"))
    maintain(rows, here)
    assert set(rows.deleted) == KINDS - {table}
    assert any(r.levelno == logging.ERROR for r in caplog.records)


@pytest.mark.parametrize("step", ["check_installations", "provider_from_settings", "reconcile"])
def test_an_unexpected_error_is_contained_and_reported(
    here: Settings,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    step: str,
) -> None:
    ran: list[str] = []

    def note(name: str, answer: Any) -> Callable[..., Any]:
        def call(*_: Any, **__: Any) -> Any:
            ran.append(name)
            if name == step:
                raise ValueError("MARKER_SECRET in customer_file.py")
            return answer

        return call

    for name, answer in (
        ("check_installations", 0),
        ("provider_from_settings", object()),
        ("reconcile", 0),
    ):
        monkeypatch.setattr(maintenance, name, note(name, answer))
    rows = Rows()
    maintain(rows, here)
    assert set(rows.deleted) == KINDS
    assert "check_installations" in ran and "provider_from_settings" in ran and step in ran
    (error,) = [r for r in caplog.records if r.levelno == logging.ERROR]
    assert "ValueError" in error.getMessage()
    assert "MARKER_SECRET" not in caplog.text and "customer_file" not in caplog.text


def test_an_unreachable_database_is_asked_once(
    here: Settings, caplog: pytest.LogCaptureFixture
) -> None:
    """Ten connection timeouts in a row would hold up the reviews."""
    rows = Rows()
    rows.failing = {t: OperationalError("DELETE", {}, Exception("refused")) for t in KINDS}
    maintain(rows, here)
    assert rows.opened == 1 and rows.deleted == []
    assert any(r.levelno == logging.ERROR for r in caplog.records)


# --- Missed pull request events ------------------------------------------------------------------


def attempt(number: int, guid: str, status: int = 502, **other: Any) -> dict[str, Any]:
    return {
        "id": number,
        "guid": guid,
        "delivered_at": datetime.now(UTC).isoformat(),
        "status_code": status,
        "event": "pull_request",
        "action": "synchronize",
        "repository_id": 1001,
        **other,
    }


def repeat(app: Settings, gh: FakeGitHub, *wanted: int) -> int:
    with httpx.Client(transport=httpx.MockTransport(gh.handler)) as http:
        return maintenance.repeat_missed_events(cast(Any, Rows(wanted)), app, http)


def test_only_missed_events_that_matter_are_asked_for_again(app: Settings) -> None:
    old = (datetime.now(UTC) - timedelta(days=4)).isoformat()
    gh = FakeGitHub()
    gh.webhook_attempts = [  # newest first, as GitHub lists them
        attempt(12, "timed out", 0),
        attempt(11, "failed twice"),
        attempt(10, "arrived later", 204),
        attempt(9, "failed twice"),
        attempt(8, "arrived later"),
        attempt(7, "arrived", 204),
        attempt(6, "closed", action="closed"),
        attempt(5, "another event", event="repository"),
        attempt(4, "not wanted", repository_id=2002),
        attempt(3, "no repository", repository_id=None),
        attempt(2, "too old", delivered_at=old),
    ]
    assert repeat(app, gh, 1001) == 2
    assert gh.redelivered == [11, 12]  # oldest event first, each once


def test_github_is_not_asked_when_nobody_wants_automatic_reviews(
    app: Settings, here: Settings
) -> None:
    gh = FakeGitHub()
    gh.webhook_attempts = [attempt(1, "a")]
    assert repeat(app, gh) == 0
    assert repeat(here, gh, 1001) == 0  # no App
    assert gh.requests == []


def test_the_requests_for_missed_events_are_limited(
    app: Settings, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    gh = FakeGitHub()
    gh.webhook_attempts = [attempt(n, f"g{n}") for n in range(1000, 0, -1)]
    monkeypatch.setattr(maintenance, "MISSED_EVENTS_PAGES", 3)
    assert repeat(app, gh, 1001) == maintenance.MISSED_EVENTS_REPEATED
    assert len(gh.requests) == 3 + maintenance.MISSED_EVENTS_REPEATED
    assert "older missed events are not repeated" in caplog.text


class Hours:
    """Hourly rounds. GitHub lists each new try, unless it refused to make one."""

    def __init__(self, app: Settings, monkeypatch: pytest.MonkeyPatch, missed: int) -> None:
        self.app, self.gh, self.now = app, FakeGitHub(), datetime.now(UTC)
        self.gh.webhook_attempts = [attempt(n, f"g{n}") for n in range(missed, 0, -1)]
        self.fails: Callable[[int], bool] = lambda number: True
        self.refused: set[int] = set()
        self._id = missed
        monkeypatch.setattr(maintenance, "utcnow", lambda: self.now)

    def run(self) -> set[int]:
        """Which events, by number, were asked for in this hour."""
        self.gh.redelivered.clear()
        self.gh.requests.clear()
        guids = {a["id"]: a["guid"] for a in self.gh.webhook_attempts}
        for number in self.refused:
            self.gh.overrides[f"/app/hook/deliveries/{number}/attempts"] = httpx.Response(404)
        repeat(self.app, self.gh, 1001)
        posts = [r for r in self.gh.requests if r.method == "POST"]
        assert len(posts) <= maintenance.MISSED_EVENTS_REPEATED
        self.now += timedelta(hours=1)
        for old in self.gh.redelivered:
            self._id += 1
            status = 502 if self.fails(int(guids[old][1:])) else 204
            new = attempt(self._id, guids[old], status, delivered_at=self.now.isoformat())
            self.gh.webhook_attempts.insert(0, new)
        return {int(guids[int(r.url.path.split("/")[-2])][1:]) for r in posts}


def test_events_that_always_fail_do_not_keep_others_waiting(
    app: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    hours = Hours(app, monkeypatch, 120)
    assert hours.run() | hours.run() | hours.run() == set(range(1, 121))
    # One that is missed now goes before all that were repeated already.
    hours.gh.webhook_attempts.insert(0, attempt(9999, "g500", delivered_at=hours.now.isoformat()))
    assert 500 in hours.run()


def test_events_that_arrive_leave_the_queue(app: Settings, monkeypatch: pytest.MonkeyPatch) -> None:
    hours = Hours(app, monkeypatch, 120)
    hours.fails = lambda number: number <= 60  # the older half never arrives
    asked = [hours.run() for _ in range(6)]
    assert set().union(*asked) == set(range(1, 121))
    assert sorted(n for hour in asked for n in hour if n > 60) == list(range(61, 121))  # once each
    # What always fails is still tried, and all of it equally often.
    often = [sum(n in hour for hour in asked) for n in range(1, 61)]
    assert max(often) - min(often) <= 1


def test_events_github_refuses_to_repeat_do_not_keep_others_waiting(
    app: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    """GitHub lists no try for these, so they look as if they had never had a turn."""
    hours = Hours(app, monkeypatch, 120)
    hours.refused = set(range(1, 61))
    asked = [hours.run() for _ in range(3)]
    assert set().union(*asked) >= set(range(61, 121))


def test_an_app_without_webhooks_missed_nothing(app: Settings) -> None:
    gh = FakeGitHub()
    gh.overrides["/app/hook/deliveries"] = httpx.Response(404)
    assert repeat(app, gh, 1001) == 0


def test_an_event_github_no_longer_has_does_not_stop_the_others(app: Settings) -> None:
    gh = FakeGitHub()
    gh.webhook_attempts = [attempt(2, "b"), attempt(1, "a")]
    gh.overrides["/app/hook/deliveries/1/attempts"] = httpx.Response(404)
    assert repeat(app, gh, 1001) == 1
    assert gh.redelivered == [2]


def test_a_rate_limit_ends_the_repeating(app: Settings) -> None:
    gh = FakeGitHub()
    gh.webhook_attempts = [attempt(2, "b"), attempt(1, "a")]
    gh.overrides["/app/hook/deliveries/1/attempts"] = httpx.Response(429)
    with pytest.raises(GitHubApiError):
        repeat(app, gh, 1001)
    assert gh.redelivered == []


# --- Installations --------------------------------------------------------------------------------


@pytest.fixture
def ended(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    """Installations whose access PRISM ended."""
    found: list[int] = []

    def mark(_db: Any, github_id: int, _now: datetime) -> bool:
        found.append(github_id)
        return True

    monkeypatch.setattr(maintenance, "mark_removed", mark)
    return found


def asked(gh: FakeGitHub) -> list[int]:
    return [int(p.rsplit("/", 1)[1]) for p in gh.api_paths() if p.startswith("/app/installations/")]


@pytest.mark.parametrize("status", [403, 500, 502])
def test_one_installation_that_fails_does_not_protect_the_next(
    app: Settings, ended: list[int], caplog: pytest.LogCaptureFixture, status: int
) -> None:
    """13 was uninstalled: its access has to end although GitHub gave no answer about 12."""
    gh = FakeGitHub()
    gh.app_installations = {11: False, 12: False}
    gh.overrides["/app/installations/12"] = httpx.Response(status)
    maintain(Rows((11, 12, 13)), app, gh)
    assert ended == [13]
    assert "installation 12" in caplog.text  # an incomplete check never looks complete


def test_an_unexpected_error_for_one_installation_is_contained(
    app: Settings, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    done = []

    def mark(_db: Any, github_id: int, _now: datetime) -> bool:
        if github_id == 11:
            raise ProgrammingError("UPDATE", {}, Exception("broken"))
        done.append(github_id)
        return True

    monkeypatch.setattr(maintenance, "mark_removed", mark)
    rows = Rows((11, 12))
    maintain(rows, app)
    assert done == [12] and rows.rollbacks == 1
    assert any(r.levelno == logging.ERROR for r in caplog.records)


@pytest.mark.parametrize(
    "answer",
    [
        httpx.Response(429, headers={"retry-after": "120"}),
        httpx.Response(403, headers={"x-ratelimit-remaining": "0"}),
        httpx.Response(403, json={"message": "You have exceeded a secondary rate limit."}),
        httpx.Response(401),  # the App's own key: the next answer would be the same
    ],
)
def test_a_rate_limit_or_refused_key_ends_the_check_at_once(
    app: Settings, ended: list[int], answer: httpx.Response
) -> None:
    gh = FakeGitHub()
    gh.overrides["/app/installations/11"] = answer
    maintain(Rows((11, 12, 13)), app, gh)
    assert asked(gh) == [11]  # once: no second try, no other installation
    assert ended == []


def test_an_outage_at_github_does_not_hold_up_reviews(app: Settings, ended: list[int]) -> None:
    tried: list[str] = []

    def down(request: httpx.Request) -> httpx.Response:
        tried.append(request.url.path)
        raise httpx.ConnectTimeout("no answer", request=request)

    gh = FakeGitHub()
    gh.handler = down  # type: ignore[method-assign]
    maintain(Rows(tuple(range(11, 61))), app, gh)
    assert len(set(tried)) == 3 and ended == []


def test_the_app_key_never_reaches_the_log(
    app: Settings, key_file: Path, caplog: pytest.LogCaptureFixture
) -> None:
    gh = FakeGitHub()
    gh.overrides["/app/installations/11"] = httpx.Response(500, text="MARKER_BODY")
    with caplog.at_level(logging.DEBUG):
        maintain(Rows((11,)), app, gh)
    sent = [r.headers["Authorization"] for r in gh.requests]
    assert sent and not any(value.split()[1] in caplog.text for value in sent)
    assert key_file.read_text().splitlines()[1] not in caplog.text
    assert "MARKER_BODY" not in caplog.text


# --- When it runs ---------------------------------------------------------------------------------


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


@pytest.fixture
def timed(monkeypatch: pytest.MonkeyPatch) -> tuple[Clock, list[float], list[float]]:
    """A clock to turn by hand, and the times of each full cycle and of each source clean-up."""
    clock = Clock()
    cycles: list[float] = []
    sources: list[float] = []
    monkeypatch.setattr(maintenance, "run_maintenance", lambda *_, **__: cycles.append(clock.now))
    monkeypatch.setattr(maintenance, "clean_sources", lambda *_: sources.append(clock.now))
    monkeypatch.setattr(maintenance, "monotonic", clock)
    return clock, cycles, sources


def busy(
    monkeypatch: pytest.MonkeyPatch, reviews: int, on_review: Callable[[int], None]
) -> list[int]:
    """A queue that never empties. The worker is told to stop during the last review."""
    events: list[threading.Event] = []
    done: list[int] = []

    def make_event() -> threading.Event:
        events.append(threading.Event())
        return events[-1]

    def review(*_: Any, **__: Any) -> None:
        done.append(1)
        on_review(len(done))
        if len(done) == reviews:
            events[0].set()

    monkeypatch.setattr(worker, "threading", type("T", (), {"Event": staticmethod(make_event)}))
    monkeypatch.setattr(worker, "beat", lambda *_: None)
    monkeypatch.setattr(worker, "claim_job", lambda *_: "a job")
    monkeypatch.setattr(worker, "process_job", review)
    return done


def test_a_queue_that_never_empties_still_gets_housekeeping(
    here: Settings,
    monkeypatch: pytest.MonkeyPatch,
    timed: tuple[Clock, list[float], list[float]],
) -> None:
    clock, cycles, sources = timed

    def ten_minutes(_: int) -> None:
        clock.now += 10 * MINUTE

    done = busy(monkeypatch, 30, ten_minutes)
    assert run_worker(monkeypatch, here, []) == 0
    assert len(done) == 30  # five hours without a pause
    assert [t - 1000 for t in cycles] == [h * 60 * MINUTE for h in range(5)]
    assert len(sources) == 30  # each review took longer than the time between two clean-ups


def test_housekeeping_is_not_run_more_often_than_configured(
    here: Settings,
    monkeypatch: pytest.MonkeyPatch,
    timed: tuple[Clock, list[float], list[float]],
) -> None:
    clock, cycles, sources = timed

    def ten_seconds(_: int) -> None:
        clock.now += 10

    busy(monkeypatch, 361, ten_seconds)
    run_worker(monkeypatch, here, [])
    gaps = [b - a for a, b in zip(cycles, cycles[1:], strict=False)]
    assert gaps == [maintenance.MAINTENANCE_INTERVAL.total_seconds()]
    gaps = [b - a for a, b in zip(sources, sources[1:], strict=False)]
    assert gaps and min(gaps) >= maintenance.SOURCE_INTERVAL.total_seconds()


def test_a_slow_cycle_is_followed_by_reviews_not_by_another_cycle(
    here: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    clock, order, running = Clock(), [], []  # type: ignore[var-annotated]

    def slow(*_: Any, **__: Any) -> None:
        assert not running
        running.append(1)
        order.append("cycle")
        clock.now += 3 * 3600  # longer than the interval
        running.pop()

    def review(_: int) -> None:
        assert not running
        order.append("review")
        clock.now += MINUTE

    monkeypatch.setattr(maintenance, "run_maintenance", slow)
    monkeypatch.setattr(maintenance, "clean_sources", lambda *_: 0)
    monkeypatch.setattr(maintenance, "monotonic", clock)
    busy(monkeypatch, 5, review)
    run_worker(monkeypatch, here, [])
    assert order == ["cycle"] + ["review"] * 5


def test_a_failed_cycle_does_not_end_the_worker_or_later_cycles(
    here: Settings, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    clock, tries = Clock(), []

    def broken(*_: Any, **__: Any) -> None:
        tries.append(clock.now)
        raise RuntimeError("MARKER_SECRET")

    def half_an_hour(_: int) -> None:
        clock.now += 30 * MINUTE

    monkeypatch.setattr(maintenance, "check_installations", broken)
    monkeypatch.setattr(maintenance, "monotonic", clock)
    done = busy(monkeypatch, 6, half_an_hour)
    assert run_worker(monkeypatch, here, []) == 0
    assert len(done) == 6 and len(tries) == 3
    assert "RuntimeError" in caplog.text and "MARKER_SECRET" not in caplog.text


def test_stopping_the_worker_ends_a_cycle_early(app: Settings) -> None:
    """Docker kills a worker that takes too long to stop, possibly in the middle of a review."""
    stop = threading.Event()
    gh = FakeGitHub()
    gh.app_installations = dict.fromkeys(range(11, 61), False)
    answer = gh.handler

    def stop_during(request: httpx.Request) -> httpx.Response:
        stop.set()
        return answer(request)

    gh.handler = stop_during  # type: ignore[method-assign]
    maintain(Rows(tuple(range(11, 61))), app, gh, stop=stop)
    assert asked(gh) == [11]
    rows = Rows()
    maintain(rows, app, gh, stop=stop)
    assert rows.opened == 0


def test_no_review_starts_after_the_signal_to_stop(
    here: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    done = busy(monkeypatch, 1, lambda _: None)
    called: list[int] = []
    monkeypatch.setattr(maintenance, "run_maintenance", lambda *_, **__: called.append(len(done)))
    clock = Clock()
    monkeypatch.setattr(maintenance, "monotonic", clock)
    run_worker(monkeypatch, here, [])
    assert len(done) == 1 and called == [0]
