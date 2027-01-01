"""Whether GitHub accepts the App's key: how the worker finds out and what the operator sees.

GitHub is simulated. The tests that use ``db`` need Postgres; the others keep the note in memory.
"""

import logging
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import TracebackType
from typing import Any, cast

import httpx
import pytest
from fastapi.testclient import TestClient
from github_fake import INSTALLATION_TOKEN, FakeGitHub
from sqlalchemy import select, text, update
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session, sessionmaker
from test_github_failures import Rows, key_file, rows  # noqa: F401  (fixtures)
from test_github_reviews import (  # noqa: F401  (fixtures)
    ALICE,
    REPO,
    Team,
    auth_settings,
    factory,
    repo,
    team,
    work,
)

from prism import monitoring
from prism.admin import check
from prism.api import main
from prism.api.main import create_app
from prism.core.config import Settings
from prism.db.models import Audit, GitHubAppStatus, Job
from prism.monitoring import github_app_health
from prism.worker import main as worker
from prism.worker import maintenance, sign_in
from prism.worker.sign_in import SignInCheck, note_sign_in

# ruff: noqa: F811  (fixtures are imported, then named as arguments)

START = datetime(2026, 12, 30, 12, tzinfo=UTC)
TOKENS = "/app/installations/11/access_tokens"


class Note:
    """Session factory and session in one. Holds the one row that the worker leaves."""

    def __init__(self) -> None:
        self.row: GitHubAppStatus | None = None
        self.info: dict[str, Any] = {}
        self.away = False

    def __call__(self) -> Note:
        return self

    def __enter__(self) -> Note:
        return self

    def __exit__(
        self, kind: type[BaseException] | None, exc: BaseException | None, tb: TracebackType | None
    ) -> None:
        pass

    def execute(self, statement: Any) -> None:
        if self.away:
            raise OperationalError("INSERT", {}, Exception("MARKER_DATABASE_DETAIL"))
        assert statement.table.name == "github_app_status"  # the check touches nothing else
        found = statement.compile().params
        self.row = GitHubAppStatus(
            id=1, state=found["state"], problem=found["problem"], checked_at=found["checked_at"]
        )

    def get(self, _model: type, _id: int) -> GitHubAppStatus | None:
        return self.row

    def commit(self) -> None:
        pass

    def health(self, now: datetime) -> monitoring.GitHubAppHealth:
        return github_app_health(cast(Session, self), now)


class Clock:
    def __init__(self) -> None:
        self.now = START

    def __call__(self) -> datetime:
        return self.now


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> Clock:
    clock = Clock()
    monkeypatch.setattr(sign_in, "utcnow", clock)
    return clock


@pytest.fixture
def note() -> Note:
    return Note()


@pytest.fixture
def app(settings: Settings, key_file: Path) -> Settings:
    return settings.model_copy(
        update={"github_app_client_id": "Iv23liTest", "github_app_private_key_file": key_file}
    )


def checker(note: Note, settings: Settings, gh: FakeGitHub) -> SignInCheck:
    return SignInCheck(
        cast("sessionmaker[Session]", note),
        settings,
        lambda: httpx.Client(transport=httpx.MockTransport(gh.handler)),
    )


def test_a_working_key_is_healthy(note: Note, app: Settings, clock: Clock) -> None:
    gh = FakeGitHub()
    checker(note, app, gh).run()
    assert note.health(clock.now)[:2] == ("healthy", None)
    assert gh.api_paths() == ["/app"]


def test_nothing_is_claimed_before_the_first_check(note: Note, clock: Clock) -> None:
    found = note.health(clock.now)
    assert (found.status, found.problem, found.checked_at) == ("unknown", None, None)


def test_an_old_success_proves_nothing(note: Note, app: Settings, clock: Clock) -> None:
    checker(note, app, FakeGitHub()).run()
    assert note.health(START + timedelta(hours=1, minutes=50)).status == "healthy"
    assert note.health(START + timedelta(hours=2, minutes=1)).status == "unknown"


@pytest.mark.parametrize(
    ("change", "problem"),
    [
        ({"github_app_client_id": None}, "missing"),
        ({"github_app_private_key_file": None}, "missing"),
        ({"github_app_private_key_file": Path("no-such-folder/app.pem")}, "unreadable"),
    ],
)
def test_credentials_that_cannot_be_used_are_reported_without_asking_github(
    note: Note, app: Settings, clock: Clock, change: dict[str, Any], problem: str
) -> None:
    gh = FakeGitHub()
    checker(note, app.model_copy(update=change), gh).run()
    found = note.health(clock.now)
    assert (found.status, found.problem) == ("degraded", problem)
    assert not gh.requests


def test_a_file_without_a_key_is_reported(
    note: Note, app: Settings, clock: Clock, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    wrong = tmp_path / "app.pem"
    wrong.write_text("MARKER_KEY_TEXT", encoding="ascii")
    with caplog.at_level(logging.DEBUG):
        checker(
            note, app.model_copy(update={"github_app_private_key_file": wrong}), FakeGitHub()
        ).run()
    found = note.health(clock.now)
    assert (found.status, found.problem) == ("degraded", "invalid")
    assert "MARKER_KEY_TEXT" not in caplog.text + found.message


def test_a_refused_key_is_reported_once_and_clears_by_itself(
    note: Note, app: Settings, clock: Clock, caplog: pytest.LogCaptureFixture
) -> None:
    gh = FakeGitHub()
    gh.overrides["/app"] = httpx.Response(401, json={"message": "answer-of-github"})
    checking = checker(note, app, gh)
    with caplog.at_level(logging.INFO, "prism"):
        for _ in range(3):
            checking.run()
            clock.now += timedelta(minutes=5)
        found = note.health(clock.now)
        assert (found.status, found.problem) == ("degraded", "refused")
        for hint in ("client ID", "private key file", "public key", "clock"):
            assert hint in found.message
        del gh.overrides["/app"]
        checking.run()  # the same worker, not restarted
    assert note.health(clock.now).status == "healthy"
    told = [r.getMessage() for r in caplog.records if r.name == "prism.worker.sign_in"]
    assert len(told) == 2 and "failed (refused)" in told[0] and "works again" in told[1]
    assert "answer-of-github" not in caplog.text and "Bearer" not in caplog.text


@pytest.mark.parametrize(
    "answer", [httpx.Response(429), httpx.Response(503), httpx.Response(200, text="<html>")]
)
def test_an_outage_says_nothing_about_the_key(
    note: Note, app: Settings, clock: Clock, monkeypatch: pytest.MonkeyPatch, answer: httpx.Response
) -> None:
    monkeypatch.setattr("prism.github.rest.time.sleep", lambda _: None)
    gh = FakeGitHub()
    gh.overrides["/app"] = answer
    checking = checker(note, app, gh)
    checking.run()
    assert note.health(clock.now).status == "unknown"
    del gh.overrides["/app"]
    checking.run()
    gh.overrides["/app"] = answer
    clock.now += timedelta(hours=1)
    checking.run()
    assert note.health(clock.now).status == "healthy"  # the last answer about the key counts


def test_github_is_asked_rarely(note: Note, app: Settings, clock: Clock) -> None:
    """A day of runs every five minutes, as the worker does them."""

    def day(checking: SignInCheck) -> int:
        before = len(gh.requests)
        for _ in range(24 * 12):
            checking.run()
            clock.now += timedelta(minutes=5)
        return len(gh.requests) - before

    gh = FakeGitHub()
    assert day(checker(note, app, gh)) == 24
    gh.overrides["/app"] = httpx.Response(401)
    assert day(checker(note, app, gh)) == 24 * 12  # so that a recovery is seen soon


@pytest.mark.parametrize("problem", [None, "refused"])
def test_what_a_review_just_showed_is_not_asked_again(
    note: Note, app: Settings, clock: Clock, problem: Any
) -> None:
    gh = FakeGitHub()
    checking = checker(note, app, gh)
    checking.run()
    for _ in range(100):
        clock.now += timedelta(minutes=5)
        note_sign_in(cast("sessionmaker[Session]", note), problem)
        checking.run()
    assert len(gh.requests) == 1


def test_the_worker_checks_between_reviews_and_survives_a_failed_check(
    app: Settings, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    now, runs = [1000.0], []

    def broken(_self: SignInCheck) -> None:
        runs.append(now[0])
        raise RuntimeError("MARKER_SECRET")

    monkeypatch.setattr(maintenance, "monotonic", lambda: now[0])
    monkeypatch.setattr(maintenance, "run_maintenance", lambda *_, **__: None)
    monkeypatch.setattr(maintenance, "clean_sources", lambda *_: 0)
    monkeypatch.setattr(SignInCheck, "run", broken)
    keeping = maintenance.Housekeeping(cast("sessionmaker[Session]", Note()), app)
    for _ in range(61):
        keeping.run_if_due()
        now[0] += 10
    assert [t - 1000 for t in runs] == [0, 300, 600]
    assert "RuntimeError" in caplog.text and "MARKER_SECRET" not in caplog.text


def test_a_note_that_cannot_be_saved_changes_nothing_else(
    note: Note, app: Settings, clock: Clock, caplog: pytest.LogCaptureFixture
) -> None:
    note.away = True
    checker(note, app, FakeGitHub()).run()
    assert "was not saved: OperationalError" in caplog.text
    assert "MARKER_DATABASE_DETAIL" not in caplog.text


@pytest.mark.parametrize("answer", [None, httpx.Response(401)])
def test_a_note_that_cannot_be_saved_does_not_harm_the_review(
    rows: Rows, app: Settings, monkeypatch: pytest.MonkeyPatch, answer: httpx.Response | None
) -> None:
    """The review goes on, or waits, just as it would have."""
    from test_github_failures import LINE, REPO, scanners

    gh = FakeGitHub()
    gh.add_pull(REPO, 7, {"app.py": "import subprocess\n"}, {"app.py": f"import os\n{LINE}\n"})
    if answer is not None:
        gh.overrides[TOKENS] = answer
    tried = []

    def away(statement: Any, real: Callable[[Any], Any] = rows.execute) -> Any:
        if getattr(getattr(statement, "table", None), "name", "") == "github_app_status":
            tried.append(1)
            raise OperationalError("INSERT", {}, Exception())
        return real(statement)

    monkeypatch.setattr(rows, "execute", away)
    worker.process_job(
        cast("sessionmaker[Session]", rows),
        rows.job.id,
        app,
        scanners,
        lambda: httpx.Client(transport=httpx.MockTransport(gh.handler)),
    )
    assert tried == [1]
    expected = ("COMPLETED", "DONE") if answer is None else ("QUEUED", "READY")
    assert (rows.audit.status, rows.job.state) == expected


@pytest.mark.parametrize("content", [None, "MARKER_KEY_TEXT"])
def test_a_worker_that_cannot_start_says_why(
    note: Note,
    app: Settings,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    content: str | None,
) -> None:
    path = tmp_path / "app.pem"
    if content:
        path.write_text(content, encoding="ascii")
    changed = app.model_copy(update={"github_app_private_key_file": path})

    class Engine:
        def dispose(self) -> None:
            pass

    monkeypatch.setattr(worker, "get_settings", lambda: changed)
    monkeypatch.setattr(worker, "configure_logging", lambda *_: None)
    monkeypatch.setattr(worker, "make_engine", lambda *_, **__: Engine())
    monkeypatch.setattr(worker, "sessionmaker", lambda *_, **__: note)
    assert worker.main(["--once"]) == 1
    found = note.health(datetime.now(UTC))
    assert (found.status, found.problem) == ("degraded", "invalid" if content else "unreadable")


@pytest.mark.parametrize(
    ("problem", "age", "code", "status"),
    [
        (None, timedelta(), 200, "healthy"),
        ("refused", timedelta(days=2), 503, "degraded"),
        (None, timedelta(hours=3), 200, "unknown"),
    ],
)
def test_the_health_address(
    note: Note,
    app: Settings,
    key_file: Path,
    monkeypatch: pytest.MonkeyPatch,
    problem: str | None,
    age: timedelta,
    code: int,
    status: str,
) -> None:
    state = "OK" if problem is None else "FAILED"
    note.row = GitHubAppStatus(
        id=1, state=state, problem=problem, checked_at=datetime.now(UTC) - age
    )
    monkeypatch.setattr(main, "Session", lambda _engine: note)
    with TestClient(create_app(app)) as client:
        response = client.get("/api/health/github")  # without signing in, like the others
    body = response.json()
    assert (response.status_code, body["status"], body["problem"]) == (code, status, problem)
    assert set(body) == {"status", "problem", "message", "checked_at"}
    # Neither the key, nor where it is, nor whose App it is.
    secret = key_file.read_text().splitlines()[1]
    for hidden in (secret, str(key_file.name), "Iv23liTest"):
        assert hidden not in response.text


def test_the_health_address_without_a_database(
    app: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    def away(_engine: object) -> None:
        raise OperationalError("SELECT", {}, Exception("MARKER_DATABASE_DETAIL"))

    monkeypatch.setattr(main, "Session", away)
    with TestClient(create_app(app)) as client:
        response = client.get("/api/health/github")
    assert (response.status_code, response.json()) == (503, {"status": "unavailable"})


# --- With the database --------------------------------------------------------------------------


def test_the_note_is_one_row_and_repeats_are_not_written(
    db: Session, factory: sessionmaker[Session], clock: Clock, settings: Settings
) -> None:
    def saved() -> tuple[str, str | None, datetime]:
        db.expire_all()
        (row,) = db.scalars(select(GitHubAppStatus)).all()
        return row.state, row.problem, row.checked_at

    db.execute(text("SET LOCAL ROLE prism_worker"))
    note_sign_in(factory, None)
    clock.now += timedelta(minutes=1)
    note_sign_in(factory, None)
    assert saved() == ("OK", None, START)
    note_sign_in(factory, "refused")  # news is written at once
    assert saved() == ("FAILED", "refused", clock.now)
    clock.now += timedelta(minutes=1)
    note_sign_in(factory, "unreadable")
    assert saved() == ("FAILED", "unreadable", clock.now)
    # The limited role behind the public address can read it.
    db.execute(text("RESET ROLE"))
    db.execute(text("SET LOCAL ROLE prism_api"))
    assert github_app_health(db, clock.now).problem == "unreadable"
    db.execute(text("RESET ROLE"))
    note_sign_in(factory, None)
    assert saved() == ("OK", None, clock.now)


def test_reviews_keep_the_health_current_and_are_not_changed_by_it(
    team: Team, db: Session, work: Callable[..., int], factory: sessionmaker[Session]
) -> None:
    def state() -> tuple[Any, ...]:
        db.expire_all()
        job, audit = db.scalars(select(Job)).one(), db.scalars(select(Audit)).one()
        return job.state, job.attempts, job.max_attempts, job.not_before, audit.status

    def health() -> str:
        db.expire_all()
        return github_app_health(db, datetime.now(UTC)).status

    team.be(ALICE, [repo(1001, REPO)])
    assert team.start().status_code == 202
    assert health() == "unknown"
    team.github.overrides[TOKENS] = team.github.overrides["/app"] = httpx.Response(401)
    work()
    waiting = state()
    assert waiting[0] == "READY" and waiting[4] == "QUEUED" and health() == "degraded"
    # Checking, looking and finding the key refused again do not touch the review.
    checking = SignInCheck(
        factory,
        team.settings,
        lambda: httpx.Client(transport=httpx.MockTransport(team.github.handler)),
    )
    for _ in range(5):
        checking.run()
        assert health() == "degraded"
    assert state() == waiting
    # The key works again: the next review clears the warning.
    team.github.overrides.clear()
    db.execute(update(Job).values(not_before=None))
    work()
    assert state()[4] == "COMPLETED" and health() == "healthy"
    assert INSTALLATION_TOKEN not in str(db.scalars(select(GitHubAppStatus)).one().__dict__)


def test_the_operators_check_lists_the_key(
    db: Session, factory: sessionmaker[Session], clock: Clock, settings: Settings
) -> None:
    def listed() -> str:
        db.expire_all()
        return check(db, settings, clock.now)["github_app_key"]

    assert listed().startswith("unknown: ")
    note_sign_in(factory, "refused")
    assert listed().startswith("degraded: GitHub refuses the App's key.")
    note_sign_in(factory, None)
    assert listed() == "ok"
    # Before the migrations have run, the check says so instead of failing.
    db.execute(text("UPDATE alembic_version SET version_num = '9d2c6f4be871'"))
    db.execute(text("ALTER TABLE github_app_status RENAME TO not_there_yet"))
    found = check(db, settings, clock.now)
    assert "expected" in found["database_version"] and found["github_app_key"].startswith("unknown")
