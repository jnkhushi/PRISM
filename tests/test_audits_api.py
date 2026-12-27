"""Fixture reviews through the API and the worker (decision D4), against the Postgres test DB.

The worker runs in-process with the recorded scanner run, so no Docker is needed. Its
sessions share the test connection through savepoints, so everything is rolled back.
"""

import uuid
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any, cast

import pytest
from fastapi.testclient import TestClient
from github_fake import FakeGitHub, installation, repo, sign_in
from sqlalchemy import select, update
from sqlalchemy.orm import Session, sessionmaker

from prism.api import audits
from prism.api.authz import REPO_ACCESS_TTL
from prism.api.problems import ProblemError
from prism.api.schemas import AuditCreate
from prism.core.config import Settings
from prism.db.models import (
    Audit,
    AuditEvent,
    AuditLogEntry,
    FindingRow,
    Job,
    Report,
    User,
    Workspace,
    WorkspaceMember,
)
from prism.review.models import RawScannerResult, Toolchain
from prism.review.scanners import RecordedScannerRunner, ScannerRunner
from prism.review.source import Snapshot
from prism.worker.main import claim_job, run_until_idle
from prism.workspaces import NEVER

FIXTURE = "sample-pr-1"
STALE = REPO_ACCESS_TTL + timedelta(minutes=1)


def _csrf(client: TestClient) -> str:
    token: str = client.get("/api/me").json()["csrf_token"]
    return token


def _start(client: TestClient) -> tuple[int, dict[str, object]]:
    response = client.post(
        "/api/audits", json={"fixture_id": FIXTURE}, headers={"X-CSRF-Token": _csrf(client)}
    )
    return response.status_code, response.json()


def _sign_in(client: TestClient, db: Session) -> User:
    sign_in(client)
    return db.scalars(select(User)).one()


def _join(
    db: Session,
    user: User,
    account: int = 1,
    *,
    status: str = "ACTIVE",
    member: str = "ACTIVE",
    age: timedelta | None = timedelta(),
) -> None:
    """Put them in a workspace. ``age``: how long ago GitHub confirmed it; None means never."""
    workspace = Workspace(github_account_id=account, login=f"account-{account}", status=status)
    db.add(workspace)
    db.flush()
    db.add(
        WorkspaceMember(
            workspace_id=workspace.id,
            user_id=user.id,
            role="MEMBER",
            status=member,
            confirmed_at=NEVER if age is None else datetime.now(UTC) - age,
        )
    )
    db.commit()


@pytest.fixture
def factory(db: Session) -> sessionmaker[Session]:
    return sessionmaker(
        bind=db.connection(), join_transaction_mode="create_savepoint", expire_on_commit=False
    )


def recorded(settings: Settings) -> ScannerRunner:
    return RecordedScannerRunner()


class ExplodingRunner:
    mode = "DOCKER"

    def run(self, head: Snapshot) -> tuple[list[RawScannerResult], Toolchain]:
        raise RuntimeError("worker crashed mid-review")


def exploding(settings: Settings) -> ScannerRunner:
    return ExplodingRunner()


def _work(
    factory: sessionmaker[Session],
    settings: Settings,
    runner: Callable[[Settings], ScannerRunner] = recorded,
) -> int:
    return run_until_idle(factory, settings, "test-worker", runner)


# --- Authorisation and validation ------------------------------------------------------------


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("GET", "/api/fixtures"),
        ("GET", f"/api/fixtures/{FIXTURE}"),
        ("GET", "/api/audits"),
        ("POST", "/api/audits"),
        ("GET", f"/api/audits/{uuid.uuid4()}"),
        ("GET", f"/api/audits/{uuid.uuid4()}/findings"),
        ("GET", f"/api/audits/{uuid.uuid4()}/report.json"),
        ("GET", f"/api/audits/{uuid.uuid4()}/report.md"),
    ],
)
def test_review_endpoints_require_sign_in(client: TestClient, method: str, path: str) -> None:
    assert client.request(method, path, json={"fixture_id": FIXTURE}).status_code == 401


def test_fixture_is_listed_with_its_diff(client: TestClient) -> None:
    sign_in(client)
    (fixture,) = client.get("/api/fixtures").json()["items"]
    assert fixture["fixture_id"] == FIXTURE
    assert {f["path"] for f in fixture["files"]} == {"refunds/service.py", "refunds/settings.py"}
    assert client.get("/api/fixtures/unknown").status_code == 404


def test_starting_a_review_needs_csrf(client: TestClient, db: Session) -> None:
    sign_in(client)
    response = client.post("/api/audits", json={"fixture_id": FIXTURE})
    assert response.status_code == 403
    assert db.scalars(select(Audit)).first() is None


@pytest.mark.parametrize(
    ("body", "status"),
    [
        ({"fixture_id": "unknown-fixture"}, 404),
        ({"fixture_id": "../etc"}, 422),
        ({"fixture_id": FIXTURE, "repository": "acme/app"}, 422),  # GitHub PRs: not yet
        ({}, 422),
    ],
)
def test_invalid_review_requests(client: TestClient, body: dict[str, str], status: int) -> None:
    sign_in(client)
    response = client.post("/api/audits", json=body, headers={"X-CSRF-Token": _csrf(client)})
    assert response.status_code == status


def test_start_is_idempotent_while_running_and_audited(client: TestClient, db: Session) -> None:
    _join(db, _sign_in(client, db))
    status, first = _start(client)
    assert status == 202
    assert first["source"] == "FIXTURE" and first["status"] == "QUEUED"
    status, second = _start(client)
    assert status == 200 and second["id"] == first["id"]
    assert len(db.scalars(select(Job)).all()) == 1
    actions = db.scalars(select(AuditLogEntry.action)).all()
    assert actions.count("audit.create") == 1


def test_another_users_review_is_404(client: TestClient, db: Session) -> None:
    sign_in(client)
    other = User(github_user_id=424242, login="someone-else")
    db.add(other)
    db.flush()
    audit = Audit(
        requested_by=other.id,
        source="FIXTURE",
        fixture_id=FIXTURE,
        repository="r",
        pr_number=1,
        pr_title="t",
        base_sha="0" * 40,
        head_sha="1" * 40,
    )
    db.add(audit)
    db.flush()
    for suffix in ("", "/findings", "/report.json", "/report.md"):
        assert client.get(f"/api/audits/{audit.id}{suffix}").status_code == 404
    assert client.get("/api/audits").json()["items"] == []
    assert client.get("/api/audits/not-a-uuid").status_code == 422


# --- Who may start the sample -------------------------------------------------------------------


@pytest.mark.parametrize(
    "workspaces",
    [
        pytest.param([], id="no workspace"),
        pytest.param([{"status": "PENDING"}], id="waiting"),
        pytest.param([{"status": "SUSPENDED"}], id="suspended"),
        pytest.param([{"member": "REMOVED"}], id="removed from it"),
        pytest.param([{"age": STALE}], id="GitHub no longer confirms it"),
        pytest.param([{"age": None}], id="let back in, never confirmed"),
        pytest.param([{"status": "PENDING"}, {"member": "REMOVED"}], id="none of several"),
    ],
)
def test_the_sample_needs_an_activated_workspace(
    client: TestClient, db: Session, workspaces: list[dict[str, Any]]
) -> None:
    user = _sign_in(client, db)
    for number, given in enumerate(workspaces, start=1):
        _join(db, user, number, **given)
    status, problem = _start(client)
    assert status == 403
    assert str(problem["type"]).endswith("workspace-not-active")
    assert db.scalars(select(Audit)).all() == []
    assert db.scalars(select(Job)).all() == []


@pytest.mark.parametrize(
    "workspaces",
    [
        pytest.param([{}], id="one"),
        pytest.param([{"status": "PENDING"}, {}, {"status": "SUSPENDED"}], id="one of several"),
        pytest.param([{"age": STALE}, {}], id="one confirmed, one not"),
    ],
)
def test_a_confirmed_member_of_an_activated_workspace_starts_it(
    client: TestClient, db: Session, github: FakeGitHub, workspaces: list[dict[str, Any]]
) -> None:
    user = _sign_in(client, db)
    for number, given in enumerate(workspaces, start=1):
        _join(db, user, number, **given)
    before = len(github.requests)
    assert _start(client)[0] == 202
    assert len(github.requests) == before  # known already, so GitHub is not asked
    audit = db.scalars(select(Audit)).one()
    job = db.scalars(select(Job)).one()
    assert (audit.workspace_id, job.workspace_id) == (None, None)  # none was picked for it


@pytest.mark.parametrize("known", [True, False])
def test_github_is_asked_before_a_member_is_refused(
    client: TestClient, db: Session, github: FakeGitHub, known: bool
) -> None:
    """The last confirmation is too old, or this person never opened a page that asks for it."""
    user = _sign_in(client, db)
    acme = installation(11, "acme")
    if known:
        _join(db, user, acme["account"]["id"], age=STALE)
    else:
        db.add(Workspace(github_account_id=acme["account"]["id"], login="acme", status="ACTIVE"))
        db.commit()
    github.installations, github.repos = [acme], {11: [repo(1001, "acme/app")]}
    assert _start(client)[0] == 202


def test_a_suspended_customer_keeps_the_sample_report(
    client: TestClient, db: Session, factory: sessionmaker[Session], settings: Settings
) -> None:
    _join(db, _sign_in(client, db))
    _, started = _start(client)
    assert _work(factory, settings) == 1
    db.execute(update(Workspace).values(status="SUSPENDED"))
    db.commit()
    assert _start(client)[0] == 403
    for suffix in ("", "/findings", "/report.json", "/report.md"):
        assert client.get(f"/api/audits/{started['id']}{suffix}").status_code == 200


@pytest.mark.parametrize(
    ("confirmed", "asked", "starts"),
    [
        ([timedelta()], [], True),
        ([STALE, timedelta()], [True], True),
        ([STALE, STALE], [True], False),
        ([None, None], [False], False),
        ([None, timedelta()], [False], True),
    ],
)
def test_nothing_is_queued_before_the_answer(
    monkeypatch: pytest.MonkeyPatch,
    settings: Settings,
    confirmed: list[timedelta | None],
    asked: list[bool],
    starts: bool,
) -> None:
    """Without a database: ``confirmed`` is how old each answer of the database is."""
    answers = iter(confirmed)

    class Stored:
        def scalar(self, _: Any) -> datetime | None:
            age = next(answers)
            return None if age is None else datetime.now(UTC) - age

    queued: list[Audit] = []
    forced: list[bool] = []
    monkeypatch.setattr(audits, "ensure_fresh", lambda *_, force: forced.append(force))
    monkeypatch.setattr(audits, "_enqueue", lambda _, audit, __: queued.append(audit))
    user = User(id=uuid.uuid4(), github_user_id=1, login="alice")
    viewer = audits.Viewer(cast(Session, Stored()), user.id, cast(Any, None), settings)
    auth = cast(Any, SimpleNamespace(user=user))

    def start(fixture_id: str) -> None:
        audits.create_audit(AuditCreate(fixture_id=fixture_id), cast(Any, None), auth, viewer)

    with pytest.raises(ProblemError) as unknown:
        start("unknown-fixture")
    assert unknown.value.status == 404 and forced == []
    if starts:
        start(FIXTURE)
    else:
        with pytest.raises(ProblemError) as refused:
            start(FIXTURE)
        assert (refused.value.status, refused.value.slug) == (403, "workspace-not-active")
    assert forced == asked
    assert [a.fixture_id for a in queued] == ([FIXTURE] if starts else [])


# --- Worker and full flow ---------------------------------------------------------------------


def test_full_review_flow(
    client: TestClient, db: Session, factory: sessionmaker[Session], settings: Settings
) -> None:
    _join(db, _sign_in(client, db))
    _, started = _start(client)
    audit_id = started["id"]
    assert client.get(f"/api/audits/{audit_id}/report.json").status_code == 409

    assert _work(factory, settings) == 1

    audit = client.get(f"/api/audits/{audit_id}").json()
    assert audit["status"] == "COMPLETED" and not audit["is_partial"]
    assert audit["scanner_mode"] == "RECORDED"
    assert [s["status"] for s in audit["scanners"]] == ["SUCCEEDED"] * 3
    stages = [(e["stage"], e["state"]) for e in audit["events"]]
    assert stages[0] == ("INTAKE", "STARTED") and stages[-1] == ("REPORTING", "DONE")
    assert audit["counts"]["VERIFIED"] == 1
    assert audit["not_checked"]
    assert audit["ignored_suppressions"] == [
        "refunds/service.py:23: nosec comment (added or changed by this pull request)"
    ]

    findings = client.get(f"/api/audits/{audit_id}/findings").json()["items"]
    assert len(findings) == sum(audit["counts"].values())
    assert all(f["status_explanation"] for f in findings)
    assert all(f["evidence"]["valid"] for f in findings)

    report = client.get(f"/api/audits/{audit_id}/report.json")
    assert report.status_code == 200
    assert "attachment" in report.headers["content-disposition"]
    assert report.json()["pull_request"]["source"] == "FIXTURE"
    markdown = client.get(f"/api/audits/{audit_id}/report.md")
    assert markdown.headers["content-type"].startswith("text/markdown")
    assert markdown.headers["x-content-type-options"] == "nosniff"
    assert "Fixture review" in markdown.text
    assert "Zq7Lp2Vx9KtR4mWc8YhB3nJd6FsG1aQe" not in markdown.text + report.text

    # Source code is not kept: the stored manifest has the file list but no diffs.
    stored = db.scalars(select(Report)).one().manifest
    assert stored["files"] and all(f["diff"] == "" for f in stored["files"])

    # Finished: a new request starts a new review instead of returning the old one.
    status, again = _start(client)
    assert status == 202 and again["id"] != audit_id
    assert db.scalars(select(Report)).first() is not None
    assert db.scalars(select(FindingRow)).first() is not None
    assert db.scalars(select(AuditEvent)).first() is not None


def test_crash_is_retried_then_failed(
    client: TestClient, db: Session, factory: sessionmaker[Session], settings: Settings
) -> None:
    _join(db, _sign_in(client, db))
    _, started = _start(client)
    assert _work(factory, settings, exploding) == 2  # max_attempts = 2
    job = db.scalars(select(Job)).one()
    db.refresh(job)
    assert (job.state, job.attempts) == ("DEAD", 2)
    audit = client.get(f"/api/audits/{started['id']}").json()
    assert audit["status"] == "FAILED"
    assert audit["failure_reason"] == "internal error while reviewing"  # no internals leaked


def test_live_lease_is_not_stolen_and_expired_lease_is_reclaimed(
    client: TestClient, db: Session, factory: sessionmaker[Session], settings: Settings
) -> None:
    _join(db, _sign_in(client, db))
    _start(client)
    job = db.scalars(select(Job)).one()
    job.state, job.attempts = "RUNNING", 1
    job.lease_expires_at = datetime.now(UTC) + timedelta(minutes=5)
    db.flush()
    with factory() as session:
        assert claim_job(session, "other-worker", timedelta(seconds=60)) is None

    job.lease_expires_at = datetime.now(UTC) - timedelta(seconds=1)
    db.flush()
    with factory() as session:
        assert claim_job(session, "other-worker", timedelta(seconds=60)) == job.id
    db.refresh(job)
    assert (job.lease_owner, job.attempts) == ("other-worker", 2)


def test_expired_job_out_of_attempts_fails_the_review(
    client: TestClient, db: Session, factory: sessionmaker[Session]
) -> None:
    _join(db, _sign_in(client, db))
    _, started = _start(client)
    job = db.scalars(select(Job)).one()
    job.state, job.attempts = "RUNNING", 2
    job.lease_expires_at = datetime.now(UTC) - timedelta(seconds=1)
    db.flush()
    with factory() as session:
        assert claim_job(session, "w", timedelta(seconds=60)) is None
    audit = client.get(f"/api/audits/{started['id']}").json()
    assert audit["status"] == "FAILED"


def test_fixture_changed_after_request_fails_without_scanning(
    client: TestClient, db: Session, factory: sessionmaker[Session], settings: Settings
) -> None:
    _join(db, _sign_in(client, db))
    _, started = _start(client)
    audit = db.get(Audit, uuid.UUID(str(started["id"])))
    assert audit is not None
    audit.head_sha = "f" * 40
    db.flush()
    _work(factory, settings, exploding)  # the runner would raise if it were reached
    body = client.get(f"/api/audits/{started['id']}").json()
    assert body["status"] == "FAILED"
    assert "changed" in body["failure_reason"]
    assert db.scalars(select(FindingRow)).first() is None
