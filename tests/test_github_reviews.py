"""Reviews of GitHub pull requests, end to end through the API and the worker.

GitHub and the scanner container are simulated here (no network, no Docker); Postgres is real.
The real scanner image is covered by test_scanner_suppression.py.
"""

import json
import logging
import uuid
from collections.abc import Callable
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
from github_fake import (
    ACCESS_TOKEN,
    INSTALLATION_TOKEN,
    SHA_A,
    SHA_B,
    FakeGitHub,
    installation,
    pull,
    repo,
    sign_in,
)
from sqlalchemy import func, select, text, update
from sqlalchemy.orm import Session, sessionmaker
from test_review_engine import FakeRunner, _bandit, all_ok, bandit_issue, raw

from prism.api.sessions import SESSION_COOKIE
from prism.core.config import Settings
from prism.db.models import (
    Audit,
    AuditLogEntry,
    FindingFeedback,
    FindingRow,
    GitHubUserToken,
    Installation,
    Job,
    RepoAccess,
    Report,
    Repository,
    UsageRecord,
    User,
    UserSession,
    WorkerHeartbeat,
    Workspace,
)
from prism.monitoring import queue_status
from prism.review.scanners import TOOLS, RecordedScannerRunner
from prism.worker.main import claim_job, process_job, run_until_idle
from prism.worker.maintenance import purge_expired, remove_abandoned_workspaces, run_maintenance

REPO = "acme/app"
LINE = "subprocess.call(cmd, shell=True)"
HEAD = {"app.py": f"import subprocess\n{LINE}\n"}
ALICE = {"id": 1, "login": "alice", "name": None, "avatar_url": None}
BOB = {"id": 2, "login": "bob", "name": None, "avatar_url": None}
EVE = {"id": 3, "login": "eve", "name": None, "avatar_url": None}


@pytest.fixture(scope="session")
def key_file(tmp_path_factory: pytest.TempPathFactory) -> Path:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    path = tmp_path_factory.mktemp("app") / "app.pem"
    path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return path


@pytest.fixture
def auth_settings(auth_settings: Settings, key_file: Path) -> Settings:
    return auth_settings.model_copy(
        update={"github_app_private_key_file": key_file, "workspace_auto_activate": True}
    )


@pytest.fixture
def factory(db: Session) -> sessionmaker[Session]:
    return sessionmaker(
        bind=db.connection(), join_transaction_mode="create_savepoint", expire_on_commit=False
    )


class Team:
    """Drives the API as several people who share one simulated GitHub."""

    def __init__(
        self, client: TestClient, github: FakeGitHub, db: Session, settings: Settings
    ) -> None:
        self.client, self.github, self.db, self.settings = client, github, db, settings
        self.sessions: dict[str, str] = {}

    def be(
        self,
        who: dict[str, Any],
        repos: list[dict[str, Any]],
        install: int = 11,
        account: str = "acme",
    ) -> None:
        """Sign in as ``who``, whose GitHub shows them exactly these repositories."""
        self.github.user = who
        self.github.installations = [installation(install, account)] if repos else []
        self.github.repos = {install: repos}
        self.client.cookies.clear()
        self.sessions[who["login"]] = sign_in(self.client)
        assert self.client.get("/api/repositories?refresh=true").status_code == 200

    def back_to(self, login: str) -> None:
        self.client.cookies.clear()
        self.client.cookies.set(SESSION_COOKIE, self.sessions[login])

    def call(self, method: str, path: str, **kwargs: Any) -> Any:
        token = self.client.get("/api/me").json().get("csrf_token", "")
        headers = {"X-CSRF-Token": token}
        return self.client.request(method, path, headers=headers, **kwargs)

    def repo_id(self, name: str = REPO) -> str:
        return str(self.db.scalar(select(Repository.id).where(Repository.full_name == name)))

    def start(self, number: int = 7, repo_id: str | None = None) -> Any:
        body = {"repository_id": repo_id or self.repo_id(), "pr_number": number}
        return self.call("POST", "/api/audits", json=body)


@pytest.fixture
def team(client: TestClient, github: FakeGitHub, db: Session, auth_settings: Settings) -> Team:
    github.add_pull(REPO, 7, {"app.py": "import subprocess\n"}, HEAD, title="Run a command")
    return Team(client, github, db, auth_settings)


def scanner(settings: Settings) -> Any:
    return FakeRunner(all_ok(_bandit(bandit_issue("B602", 2, LINE))))


@pytest.fixture
def work(factory: sessionmaker[Session], team: Team) -> Callable[..., int]:
    def run(runner: Any = scanner) -> int:
        # As in production: the worker signs in as its own limited role.
        team.db.execute(text("SET LOCAL ROLE prism_worker"))
        try:
            return run_until_idle(
                factory,
                team.settings,
                "test-worker",
                runner,
                lambda: httpx.Client(transport=httpx.MockTransport(team.github.handler)),
            )
        finally:
            team.db.execute(text("RESET ROLE"))

    return run


# --- The whole path ----------------------------------------------------------------------------


def test_real_pull_request_is_reviewed_end_to_end(team: Team, work: Callable[..., int]) -> None:
    team.be(ALICE, [repo(1001, REPO)])
    started = team.start()
    assert started.status_code == 202
    audit = started.json()
    assert (audit["source"], audit["status"], audit["head_sha"]) == ("GITHUB", "QUEUED", SHA_A)

    assert work() == 1
    done = team.client.get(f"/api/audits/{audit['id']}").json()
    assert (done["status"], done["merge_base_sha"]) == ("COMPLETED", SHA_B)
    assert any("does not change" in item for item in done["not_checked"])
    (finding,) = team.client.get(f"/api/audits/{audit['id']}/findings").json()["items"]
    assert (finding["path"], finding["start_line"], finding["introduced"]) == ("app.py", 2, True)
    assert [2, LINE] in finding["evidence"]["lines"]
    report = team.client.get(f"/api/audits/{audit['id']}/report.md").text
    assert "Fixture review" not in report and REPO in report


@pytest.mark.parametrize(("key_on_worker", "status"), [(True, 202), (False, 503)])
def test_the_api_accepts_reviews_without_holding_the_key(
    team: Team, work: Callable[..., int], key_on_worker: bool, status: int
) -> None:
    """As in production, where only the worker is given the App's private key."""
    team.client.app.state.settings = team.settings.model_copy(  # type: ignore[attr-defined]
        update={"github_app_private_key_file": None, "github_app_key_on_worker": key_on_worker}
    )
    team.be(ALICE, [repo(1001, REPO)])
    assert team.client.get("/api/about").json()["reviews_possible"] == key_on_worker
    started = team.start()
    assert started.status_code == status
    assert work() == (1 if key_on_worker else 0)
    if key_on_worker:
        done = team.client.get(f"/api/audits/{started.json()['id']}").json()
        assert done["status"] == "COMPLETED"


def test_worker_token_is_limited_to_one_repository_and_read_only(
    team: Team, work: Callable[..., int], caplog: pytest.LogCaptureFixture
) -> None:
    team.be(ALICE, [repo(1001, REPO), repo(1002, "acme/secret")])
    team.start()
    with caplog.at_level(logging.DEBUG):
        work()
    (mint,) = [r for r in team.github.requests if r.url.path.endswith("/access_tokens")]
    assert json.loads(mint.content) == {
        "repository_ids": [1001],
        "permissions": {"contents": "read", "metadata": "read", "pull_requests": "read"},
    }
    reads = [r for r in team.github.requests if "/git/" in r.url.path or "/compare/" in r.url.path]
    assert reads and all(
        r.headers["Authorization"] == f"Bearer {INSTALLATION_TOKEN}" for r in reads
    )
    assert INSTALLATION_TOKEN not in caplog.text
    stored = json.dumps([r.report_json for r in team.db.scalars(select(Report))])
    assert INSTALLATION_TOKEN not in stored


def test_review_uses_the_commit_that_was_requested(team: Team, work: Callable[..., int]) -> None:
    team.be(ALICE, [repo(1001, REPO)])
    audit = team.start().json()
    moved = "d" * 40
    team.github.commits[moved] = {"app.py": "print('new push')\n"}
    team.github.pull_details[(REPO, 7)]["head"]["sha"] = moved
    work()
    done = team.client.get(f"/api/audits/{audit['id']}").json()
    assert done["head_sha"] == SHA_A and done["status"] == "COMPLETED"
    assert not any(moved in p for p in team.github.api_paths())


def test_recorded_scanners_never_stand_in_for_customer_code(
    team: Team, work: Callable[..., int]
) -> None:
    team.be(ALICE, [repo(1001, REPO)])
    audit = team.start().json()
    work(lambda settings: RecordedScannerRunner())
    done = team.client.get(f"/api/audits/{audit['id']}").json()
    assert done["status"] == "FAILED" and "cannot run the scanners" in done["failure_reason"]


# --- Who may start a review --------------------------------------------------------------------


@pytest.mark.parametrize(
    "body",
    [
        {},
        {"repository_id": str(uuid.uuid4())},
        {"pr_number": 7},
        {"fixture_id": "sample-pr-1", "repository_id": str(uuid.uuid4()), "pr_number": 7},
        {"fixture_id": "sample-pr-1", "pr_number": 7},
        {"repository_id": str(uuid.uuid4()), "pr_number": 0},
    ],
)
def test_request_must_name_exactly_one_target(team: Team, body: dict[str, Any]) -> None:
    team.be(ALICE, [repo(1001, REPO)])
    assert team.call("POST", "/api/audits", json=body).status_code == 422


def test_new_customers_wait_for_activation(team: Team, db: Session) -> None:
    team.be(ALICE, [repo(1001, REPO)])
    db.execute(update(Workspace).values(status="PENDING"))
    response = team.start()
    assert response.status_code == 403
    assert response.json()["type"].endswith("workspace-not-active")
    assert db.scalar(select(func.count()).select_from(Job)) == 0


def test_activation_is_off_unless_configured(settings: Settings) -> None:
    assert settings.workspace_auto_activate is False


def test_start_re_checks_access_with_github_now(team: Team) -> None:
    """The 10-minute cache may still say yes; GitHub's answer at this moment decides."""
    team.be(ALICE, [repo(1001, REPO)])
    team.github.overrides[f"/repos/{REPO}/pulls/7"] = httpx.Response(404)
    assert team.start().status_code == 404


def test_closed_and_oversized_pull_requests_are_refused(team: Team) -> None:
    team.be(ALICE, [repo(1001, REPO)])
    detail = team.github.pull_details[(REPO, 7)]
    detail["state"] = "closed"
    assert team.start().status_code == 409
    detail |= {"state": "open", "changed_files": 301}
    assert team.start().status_code == 422


def test_daily_limit_counts_reviews_even_after_they_are_deleted(
    team: Team, db: Session, work: Callable[..., int]
) -> None:
    team.be(ALICE, [repo(1001, REPO)])
    db.execute(update(Workspace).values(daily_review_limit=1))
    audit = team.start().json()
    work()
    assert team.call("DELETE", f"/api/audits/{audit['id']}").status_code == 204
    response = team.start()
    assert response.status_code == 429 and response.json()["type"].endswith("review-limit")
    db.execute(update(Workspace).values(usage_day=date(2020, 1, 1)))
    assert team.start().status_code == 202


def test_same_commit_is_not_reviewed_twice_at_once(team: Team, db: Session) -> None:
    team.be(ALICE, [repo(1001, REPO)])
    first = team.start()
    second = team.start()
    assert (first.status_code, second.status_code) == (202, 200)
    assert first.json()["id"] == second.json()["id"]
    assert db.scalar(select(Workspace.usage_count)) == 1


# --- Who may read a review ---------------------------------------------------------------------

READS = ("", "/findings", "/report.json", "/report.md")


def test_teammates_share_reviews_and_outsiders_see_nothing(
    team: Team, work: Callable[..., int]
) -> None:
    team.be(ALICE, [repo(1001, REPO)])
    audit = team.start().json()
    work()
    repo_id = team.repo_id()

    team.be(BOB, [repo(1001, REPO)])  # a teammate with read access
    for path in READS:
        assert team.client.get(f"/api/audits/{audit['id']}{path}").status_code == 200
    assert [a["id"] for a in team.client.get("/api/audits").json()["items"]] == [audit["id"]]

    team.be(EVE, [repo(2002, "eve/own")], install=22)  # another customer
    for path in READS:
        assert team.client.get(f"/api/audits/{audit['id']}{path}").status_code == 404
    assert team.client.get("/api/audits").json()["items"] == []
    assert team.client.get(f"/api/audits?repository_id={repo_id}").json()["items"] == []
    assert team.client.get(f"/api/repositories/{repo_id}/export.json").status_code == 404
    assert team.start(repo_id=repo_id).status_code == 404
    url = f"/api/audits/{audit['id']}"
    assert team.call("DELETE", url).status_code == 404
    assert team.call("POST", f"{url}/cancel").status_code == 404
    assert team.call("DELETE", f"/api/repositories/{repo_id}/reviews").status_code == 404


def test_same_organisation_without_repository_access_sees_nothing(
    team: Team, work: Callable[..., int]
) -> None:
    team.be(ALICE, [repo(1001, REPO)])
    audit = team.start().json()
    work()
    team.be(BOB, [repo(1003, "acme/website")])  # same customer, other repository
    assert team.client.get(f"/api/audits/{audit['id']}").status_code == 404
    assert team.client.get("/api/audits").json()["items"] == []


def test_losing_access_on_github_ends_access_to_old_reviews(
    team: Team, db: Session, work: Callable[..., int]
) -> None:
    team.be(ALICE, [repo(1001, REPO)])
    audit = team.start().json()
    work()
    team.github.repos = {11: []}
    db.execute(update(RepoAccess).values(checked_at=datetime.now(UTC) - timedelta(minutes=11)))
    assert team.client.get(f"/api/audits/{audit['id']}").status_code == 404
    assert team.client.get("/api/audits").json()["items"] == []


def test_history_stays_behind_when_a_repository_changes_owner(
    team: Team, work: Callable[..., int]
) -> None:
    team.be(ALICE, [repo(1001, REPO)])
    audit = team.start().json()
    work()
    # The same GitHub repository is transferred to another account.
    team.be(EVE, [repo(1001, "eve/app", admin=True)], install=22)
    assert team.client.get(f"/api/audits/{audit['id']}").status_code == 404
    assert team.client.get("/api/audits").json()["items"] == []
    repo_id = team.repo_id("eve/app")
    assert team.client.get(f"/api/repositories/{repo_id}/export.json").json()["reviews"] == []
    deleted = team.call("DELETE", f"/api/repositories/{repo_id}/reviews").json()
    assert deleted == {"deleted_reviews": 0}


def test_workspace_follows_the_account_id_not_the_name(team: Team, db: Session) -> None:
    team.be(ALICE, [repo(1001, REPO)])
    first = db.scalar(select(Workspace.id))
    # Reinstalled (new installation ID) and renamed, but the same GitHub account.
    team.github.installations = [installation(12, "acme-renamed", account_id=9011)]
    team.github.repos = {12: [repo(1001, REPO)]}
    team.client.get("/api/repositories?refresh=true")
    workspace = db.scalars(select(Workspace)).one()
    db.refresh(workspace)
    assert (workspace.id, workspace.login) == (first, "acme-renamed")


# --- The worker --------------------------------------------------------------------------------


def _prepare(team: Team) -> dict[str, Any]:
    team.be(ALICE, [repo(1001, REPO)])
    body: dict[str, Any] = team.start().json()
    return body


def _status(team: Team, audit: dict[str, Any]) -> dict[str, Any]:
    team.db.expire_all()
    body: dict[str, Any] = team.client.get(f"/api/audits/{audit['id']}").json()
    return body


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        (update(Workspace).values(status="SUSPENDED"), "not active"),
        (update(Installation).values(workspace_id=None), "different GitHub account"),
    ],
)
def test_worker_checks_the_customer_again(
    team: Team, db: Session, work: Callable[..., int], change: Any, reason: str
) -> None:
    audit = _prepare(team)
    db.execute(change)
    work()
    db.expire_all()
    row = db.get(Audit, uuid.UUID(audit["id"]))
    assert row is not None and row.status == "FAILED"
    assert reason in (row.failure_reason or "")
    assert not any("/git/" in p for p in team.github.api_paths())


@pytest.mark.parametrize("status", [403, 404, 422])
def test_uninstalled_app_fails_with_a_plain_reason(
    team: Team, work: Callable[..., int], status: int
) -> None:
    audit = _prepare(team)
    team.github.overrides["/app/installations/11/access_tokens"] = httpx.Response(status)
    work()
    done = _status(team, audit)
    assert done["status"] == "FAILED" and "no longer lets PRISM" in done["failure_reason"]


def test_rate_limit_waits_without_using_up_attempts(
    team: Team, db: Session, work: Callable[..., int]
) -> None:
    audit = _prepare(team)
    reset = int((datetime.now(UTC) + timedelta(minutes=20)).timestamp())
    tree = f"/repos/{REPO}/git/trees/{SHA_A}"
    headers = {"x-ratelimit-remaining": "0", "x-ratelimit-reset": str(reset)}
    team.github.overrides[tree] = httpx.Response(403, headers=headers)
    for _ in range(3):
        assert work() == 1
        job = db.scalars(select(Job)).one()
        db.refresh(job)
        assert (job.state, job.not_before) == ("READY", datetime.fromtimestamp(reset, UTC))
        assert work() == 0  # not before GitHub allows it again
        db.execute(update(Job).values(not_before=None))
    del team.github.overrides[tree]
    work()
    assert _status(team, audit)["status"] == "COMPLETED"


def test_github_outage_is_retried_then_reported(
    team: Team, db: Session, work: Callable[..., int]
) -> None:
    audit = _prepare(team)
    team.github.overrides[f"/repos/{REPO}/git/trees/{SHA_A}"] = httpx.Response(502)
    work()
    assert _status(team, audit)["status"] == "QUEUED"
    db.execute(update(Job).values(not_before=None))
    work()
    done = _status(team, audit)
    assert done["status"] == "FAILED" and "not reachable" in done["failure_reason"]


def test_a_refused_app_key_costs_no_review(
    team: Team, db: Session, work: Callable[..., int]
) -> None:
    audit = _prepare(team)
    tokens = "/app/installations/11/access_tokens"
    team.github.overrides[tokens] = httpx.Response(401)
    for _ in range(5):  # more often than a review may fail
        assert work() == 1
        assert _status(team, audit)["status"] == "QUEUED"
        assert work() == 0  # not again at once
        db.execute(update(Job).values(not_before=None))
    # Asking for it again gives the one that waits, and it counts once.
    again = team.start()
    assert (again.status_code, again.json()["id"]) == (200, audit["id"])
    del team.github.overrides[tokens]
    assert work() == 1
    assert _status(team, audit)["status"] == "COMPLETED"
    assert db.scalar(select(func.count()).select_from(UsageRecord)) == 1
    assert db.scalar(select(func.count()).select_from(Report)) == 1


def test_a_review_that_waits_for_the_app_key_can_be_cancelled(
    team: Team, db: Session, work: Callable[..., int]
) -> None:
    audit = _prepare(team)
    team.github.overrides["/app/installations/11/access_tokens"] = httpx.Response(401)
    work()
    assert team.call("POST", f"/api/audits/{audit['id']}/cancel").status_code == 200
    team.github.overrides.clear()
    db.execute(update(Job).values(not_before=None))
    work()
    assert _status(team, audit)["status"] == "CANCELLED"
    assert db.scalar(select(func.count()).select_from(Report)) == 0


def test_cancelled_while_running_writes_no_results(
    team: Team, db: Session, work: Callable[..., int]
) -> None:
    audit = _prepare(team)

    class CancelDuringScan(FakeRunner):
        def run(self, head: Any) -> Any:
            assert team.call("POST", f"/api/audits/{audit['id']}/cancel").status_code == 200
            return super().run(head)

    work(lambda settings: CancelDuringScan(all_ok()))
    assert _status(team, audit)["status"] == "CANCELLED"
    assert db.scalar(select(func.count()).select_from(Report)) == 0
    assert db.scalars(select(Job.state)).one() == "DONE"
    assert team.call("POST", f"/api/audits/{audit['id']}/cancel").status_code == 409


def test_cancelled_while_waiting_never_runs(team: Team, work: Callable[..., int]) -> None:
    audit = _prepare(team)
    team.call("POST", f"/api/audits/{audit['id']}/cancel")
    assert work() == 0
    assert _status(team, audit)["status"] == "CANCELLED"


def test_deleted_while_running_leaves_nothing_behind(
    team: Team, db: Session, work: Callable[..., int]
) -> None:
    audit = _prepare(team)

    class DeleteDuringScan(FakeRunner):
        def run(self, head: Any) -> Any:
            assert team.call("DELETE", f"/api/audits/{audit['id']}").status_code == 204
            return super().run(head)

    work(lambda settings: DeleteDuringScan(all_ok()))
    for table in (Audit, Job, Report, FindingRow):
        assert db.scalar(select(func.count()).select_from(table)) == 0


def test_worker_that_lost_its_lease_writes_nothing(
    team: Team, db: Session, factory: sessionmaker[Session], work: Callable[..., int]
) -> None:
    """Worker A stalls, worker B takes over: A must not add a second set of results."""
    audit = _prepare(team)
    http = lambda: httpx.Client(transport=httpx.MockTransport(team.github.handler))  # noqa: E731

    class Stalls(FakeRunner):
        def run(self, head: Any) -> Any:
            db.execute(update(Job).values(lease_expires_at=datetime.now(UTC) - timedelta(1)))
            assert work() == 1  # worker B claims the job and finishes it
            return super().run(head)

    with factory() as session:
        job_id = claim_job(session, "worker-a", timedelta(minutes=10))
    assert job_id is not None
    process_job(factory, job_id, team.settings, lambda settings: Stalls(all_ok()), http)
    assert _status(team, audit)["status"] == "COMPLETED"
    assert db.scalar(select(func.count()).select_from(Report)) == 1
    assert db.scalar(select(func.count()).select_from(FindingRow)) == 1


def test_queue_alternates_between_customers(
    team: Team, db: Session, factory: sessionmaker[Session]
) -> None:
    """One customer queueing many reviews first must not make everyone else wait."""
    team.be(ALICE, [repo(1001, REPO)])
    for number in (7, 8, 9):
        team.github.pull_details[(REPO, number)] = {
            **team.github.pull_details[(REPO, 7)],
            **{"number": number},
        }
        assert team.start(number).status_code == 202
    team.github.pull_details[("eve/own", 1)] = {
        **pull(1),
        "changed_files": 1,
        "additions": 1,
        "deletions": 0,
        "commits": 1,
    }
    team.be(EVE, [repo(2002, "eve/own")], install=22)
    assert team.start(1, team.repo_id("eve/own")).status_code == 202
    order = []
    for _ in range(4):
        with factory() as session:
            job_id = claim_job(session, "w", timedelta(minutes=10))
            job = session.get(Job, job_id)
            assert job is not None
            order.append(session.scalar(select(Audit.repository).where(Audit.id == job.audit_id)))
    assert order[:2] == [REPO, "eve/own"]


def test_worker_reports_that_it_is_alive(work: Callable[..., int], db: Session) -> None:
    work()
    assert db.scalar(select(WorkerHeartbeat.worker_id)) == "test-worker"


# --- Deleting, exporting, disconnecting ----------------------------------------------------------


def test_only_the_requester_or_a_repository_admin_can_delete(
    team: Team, db: Session, work: Callable[..., int]
) -> None:
    team.be(ALICE, [repo(1001, REPO)])
    audit = team.start().json()
    work()
    url = f"/api/audits/{audit['id']}"
    team.be(BOB, [repo(1001, REPO, push=True)])
    assert team.client.get(url).json()["can_delete"] is False
    assert team.call("DELETE", url).status_code == 403
    assert team.call("DELETE", f"/api/repositories/{team.repo_id()}/reviews").status_code == 404
    team.be(BOB, [repo(1001, REPO, admin=True)])
    assert team.client.get(url).json()["can_delete"] is True
    response = team.call("DELETE", f"/api/repositories/{team.repo_id()}/reviews")
    assert response.json() == {"deleted_reviews": 1}
    for table in (Audit, Job, FindingRow, Report):
        assert db.scalar(select(func.count()).select_from(table)) == 0
    assert "repository.delete_reviews" in db.scalars(select(AuditLogEntry.action)).all()


def test_changing_anything_needs_the_csrf_token(team: Team) -> None:
    audit = _prepare(team)
    url, repo_url = f"/api/audits/{audit['id']}", f"/api/repositories/{team.repo_id()}/reviews"
    feedback = f"{url}/findings/X/feedback"
    for method, path in (
        ("DELETE", url),
        ("POST", f"{url}/cancel"),
        ("PUT", feedback),
        ("DELETE", repo_url),
        ("POST", "/api/me/disconnect"),
        ("DELETE", "/api/me"),
    ):
        body = {"json": {"rating": "CORRECT"}} if method == "PUT" else {}
        assert team.client.request(method, path, **body).status_code == 403, path  # type: ignore[arg-type]


def test_export_contains_every_report(team: Team, work: Callable[..., int]) -> None:
    audit = _prepare(team)
    work()
    second = team.start().json()
    work()
    data = team.client.get(f"/api/repositories/{team.repo_id()}/export.json").json()
    assert data["repository"] == REPO
    assert [r["id"] for r in data["reviews"]] == [audit["id"], second["id"]]
    assert data["reviews"][0]["report"]["summary"]["findings"] == 1


def test_disconnect_revokes_at_github_and_signs_out_everywhere(
    team: Team, db: Session, work: Callable[..., int]
) -> None:
    audit = _prepare(team)
    work()
    response = team.call("POST", "/api/me/disconnect")
    assert response.json() == {"revoked_at_github": True}
    assert team.github.grants_revoked == [ACCESS_TOKEN]
    for table in (GitHubUserToken, RepoAccess, UserSession):
        assert db.scalar(select(func.count()).select_from(table)) == 0
    team.back_to("alice")
    assert team.client.get("/api/me").status_code == 401
    assert db.get(Audit, uuid.UUID(audit["id"])) is not None  # the team's history stays


def test_disconnect_forgets_the_token_even_if_github_is_down(team: Team, db: Session) -> None:
    _prepare(team)
    team.github.overrides["/applications/Iv23liTESTCLIENTID/grant"] = httpx.Response(500)
    assert team.call("POST", "/api/me/disconnect").json() == {"revoked_at_github": False}
    assert db.scalar(select(func.count()).select_from(GitHubUserToken)) == 0


def test_deleting_an_account_removes_the_person_not_the_teams_reviews(
    team: Team, db: Session, work: Callable[..., int]
) -> None:
    audit = _prepare(team)
    sample = team.call("POST", "/api/audits", json={"fixture_id": "sample-pr-1"})
    assert (sample.status_code, sample.json()["source"]) == (202, "FIXTURE")
    assert team.call("DELETE", "/api/me").status_code == 200
    db.expire_all()
    assert db.scalar(select(func.count()).select_from(User)) == 0
    (kept,) = db.scalars(select(Audit)).all()
    assert (str(kept.id), kept.requested_by) == (audit["id"], None)
    work()
    db.refresh(kept)
    assert kept.status == "COMPLETED"


def test_last_sign_out_forgets_the_github_token(team: Team, db: Session) -> None:
    team.be(ALICE, [repo(1001, REPO)])
    first = team.sessions["alice"]
    team.be(ALICE, [repo(1001, REPO)])  # a second browser
    team.call("POST", "/api/auth/logout")
    assert db.scalar(select(func.count()).select_from(GitHubUserToken)) == 1
    team.client.cookies.clear()
    team.client.cookies.set(SESSION_COOKIE, first)
    team.call("POST", "/api/auth/logout")
    assert db.scalar(select(func.count()).select_from(GitHubUserToken)) == 0


def test_retention_deletes_old_reviews_of_each_customer(
    team: Team, db: Session, work: Callable[..., int]
) -> None:
    _prepare(team)
    work()
    now = datetime.now(UTC)
    db.execute(update(Workspace).values(retention_days=30))
    db.execute(update(Audit).values(created_at=now - timedelta(days=29)))
    assert purge_expired(db, now)["reviews"] == 0
    db.execute(update(Audit).values(created_at=now - timedelta(days=31)))
    assert purge_expired(db, now)["reviews"] == 1
    assert db.scalar(select(func.count()).select_from(Report)) == 0
    entry = db.scalars(select(AuditLogEntry).where(AuditLogEntry.action == "retention.purge")).one()
    assert entry.details["reviews"] == 1


def test_one_refused_deletion_does_not_stop_retention(
    team: Team, db: Session, factory: sessionmaker[Session], settings: Settings,
    work: Callable[..., int], caplog: pytest.LogCaptureFixture,
) -> None:  # fmt: skip
    """The hourly run commits each kind by itself. Here Postgres refuses one that comes later."""
    _prepare(team)
    work()
    db.execute(update(Workspace).values(retention_days=30))
    db.execute(update(Audit).values(created_at=datetime.now(UTC) - timedelta(days=31)))
    db.execute(
        text(
            "CREATE FUNCTION refuse_delete() RETURNS trigger LANGUAGE plpgsql AS "
            "$$ BEGIN RAISE EXCEPTION 'refused by the test'; END $$"
        )
    )
    db.execute(
        text(
            "CREATE TRIGGER refuse_delete BEFORE DELETE ON oauth_login_states "
            "FOR EACH STATEMENT EXECUTE FUNCTION refuse_delete()"
        )
    )
    run_maintenance(factory, settings)
    assert db.scalar(select(func.count()).select_from(Audit)) == 0
    entry = db.scalars(select(AuditLogEntry).where(AuditLogEntry.action == "retention.purge")).one()
    assert entry.details == {"reviews": 1}
    assert "deleting old login_states" in caplog.text


def test_health_follows_the_scanners_of_the_latest_review(
    team: Team, db: Session, settings: Settings, work: Callable[..., int]
) -> None:
    """The outcomes are written by the real worker, from what a scanner container returns."""

    def health() -> str:
        return queue_status(db, settings, datetime.now(UTC))

    def broken(tools: tuple[str, ...]) -> Callable[[Settings], FakeRunner]:
        bad = {t: raw(t, "", exit_code=2, stderr=f"MARKER in {REPO}/app.py") for t in tools}
        return lambda _: FakeRunner([bad.get(r.tool, r) for r in all_ok()])

    _prepare(team)
    assert work(broken(TOOLS)) == 1
    assert health() == "ok"  # it is tried once more before anyone is alarmed
    db.execute(update(Job).values(not_before=None))
    db.commit()
    assert work(broken(TOOLS)) == 1
    assert db.scalars(select(Audit.status)).all() == ["FAILED"]
    assert health() == "scanners-failing"  # and nothing about the repository or the error

    assert team.start().status_code == 202
    assert health() == "scanners-failing"  # a review that only waits proves nothing yet
    assert work(broken(TOOLS[1:])) == 1  # one of three works, and it finds nothing
    assert health() == "ok"


def test_source_left_by_a_killed_worker_is_removed(tmp_path: Path) -> None:
    (tmp_path / "ws-old").mkdir()
    (tmp_path / "keep").mkdir()
    later = datetime.now(UTC).timestamp() + 3 * 3600
    assert remove_abandoned_workspaces(tmp_path, 2 * 3600) == (0, {})  # still in use
    assert remove_abandoned_workspaces(tmp_path, 2 * 3600, now=later) == (1, {})
    assert [p.name for p in tmp_path.iterdir()] == ["keep"]


# --- Feedback and workspaces ---------------------------------------------------------------------


def test_feedback_is_personal_and_never_changes_the_verdict(
    team: Team, db: Session, work: Callable[..., int]
) -> None:
    audit = _prepare(team)
    work()
    url = f"/api/audits/{audit['id']}/findings"
    (before,) = team.client.get(url).json()["items"]
    target = f"{url}/{before['public_id']}/feedback"
    assert team.call("PUT", target, json={"rating": "INCORRECT"}).status_code == 204
    assert team.call("PUT", target, json={"rating": "CORRECT"}).status_code == 204
    (after,) = team.client.get(url).json()["items"]
    assert after["my_feedback"] == "CORRECT"
    assert {**after, "my_feedback": None} == before
    assert db.scalar(select(func.count()).select_from(FindingFeedback)) == 1
    assert team.call("PUT", target, json={"rating": "VERIFIED"}).status_code == 422
    unknown = f"{url}/PRISM-NOPE/feedback"
    assert team.call("PUT", unknown, json={"rating": "CORRECT"}).status_code == 404
    team.be(BOB, [repo(1001, REPO)])
    assert team.client.get(url).json()["items"][0]["my_feedback"] is None


def test_workspaces_show_limits_and_use_only_to_their_members(team: Team) -> None:
    _prepare(team)
    (mine,) = team.client.get("/api/workspaces").json()["items"]
    assert (mine["login"], mine["status"], mine["reviews_used_today"]) == ("acme", "ACTIVE", 1)
    team.be(EVE, [])
    assert team.client.get("/api/workspaces").json()["items"] == []
