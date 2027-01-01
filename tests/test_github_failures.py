"""What the worker does when GitHub or the scanners fail: retry or not, and with which reason.

No network, Docker or database: GitHub is simulated and ``Rows`` stands in for the few database
calls one review makes. The same paths run against Postgres in test_github_reviews.py.
"""

import json
import logging
import uuid
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import TracebackType
from typing import Any, cast
from unittest.mock import MagicMock

import httpx
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from github_fake import (
    ACCESS_TOKEN,
    CLIENT_ID,
    INSTALLATION_TOKEN,
    SHA_A,
    SHA_B,
    FakeGitHub,
    installation,
)
from pydantic import SecretStr
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.sql.dml import Update
from test_review_engine import FakeRunner, _bandit, all_ok, bandit_issue, raw

from prism.api import auth, github_access
from prism.api.github_access import ReauthRequiredError
from prism.api.repos import github_problem
from prism.api.sessions import AuthKeys, token_context
from prism.core.config import Settings
from prism.core.crypto import TokenCipher
from prism.db.models import (
    Audit,
    AuditEvent,
    FindingRow,
    Installation,
    Job,
    Report,
    Repository,
    ScannerRunRow,
    Workspace,
)
from prism.github.rest import ErrorCode, GitHubApiError
from prism.github.user_oauth import GitHubOAuthError, UserTokens, refresh_user_token
from prism.review.models import RawScannerResult, Toolchain
from prism.review.source import Snapshot
from prism.worker.main import process_job

REPO = "acme/app"
LINE = "subprocess.call(cmd, shell=True)"
TOKENS = "/app/installations/11/access_tokens"
INSTALLED = "/app/installations/11"
READ = {"contents": "read", "metadata": "read", "pull_requests": "read"}


class Rows:
    """One queued review and its rows. Serves as the session factory and as the session."""

    def __init__(self) -> None:
        self.workspace = Workspace(id=uuid.uuid4(), status="ACTIVE", login="acme")
        self.installation = Installation(
            id=uuid.uuid4(), github_installation_id=11, workspace_id=self.workspace.id
        )
        self.repo = Repository(id=uuid.uuid4(), github_repo_id=1001, full_name=REPO)
        self.audit = Audit(
            id=uuid.uuid4(),
            source="GITHUB",
            repository=REPO,
            pr_number=7,
            pr_title="Run a command",
            base_sha=SHA_B,
            head_sha=SHA_A,
            status="QUEUED",
            is_partial=False,
            created_at=datetime.now(UTC),
        )
        self.job = Job(
            id=uuid.uuid4(), audit_id=self.audit.id, state="RUNNING", attempts=1, max_attempts=2
        )
        self.added: list[Any] = []
        self.credited = 0

    def __call__(self) -> Rows:
        return self

    def __enter__(self) -> Rows:
        return self

    def __exit__(
        self, kind: type[BaseException] | None, exc: BaseException | None, tb: TracebackType | None
    ) -> None:
        pass

    def get(self, model: type, _id: uuid.UUID) -> Any:
        found: dict[type, Any] = {Job: self.job, Audit: self.audit}
        return found[model]

    def scalars(self, _statement: Any) -> Any:
        rows = self

        class Result:
            def first(self) -> Job:
                return rows.job

        return Result()

    def execute(self, statement: Any) -> Any:
        rows = self
        if isinstance(statement, Update):
            self.credited += 1

        class Result:
            def one_or_none(self) -> Any:
                return rows.audit, rows.repo, rows.installation, rows.workspace

        return Result()

    def add(self, row: Any) -> None:
        self.added.append(row)

    def commit(self) -> None:
        pass

    def of(self, model: type) -> list[Any]:
        return [row for row in self.added if isinstance(row, model)]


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
def gh() -> FakeGitHub:
    fake = FakeGitHub()
    fake.add_pull(REPO, 7, {"app.py": "import subprocess\n"}, {"app.py": f"import os\n{LINE}\n"})
    return fake


@pytest.fixture
def rows() -> Rows:
    return Rows()


def scanners(settings: Settings) -> FakeRunner:
    return FakeRunner(all_ok(_bandit(bandit_issue("B602", 2, LINE))))


@pytest.fixture
def review(gh: FakeGitHub, rows: Rows, settings: Settings, key_file: Path) -> Callable[..., None]:
    ready = settings.model_copy(
        update={"github_app_client_id": "Iv23liTest", "github_app_private_key_file": key_file}
    )

    def run(
        runner: Any = scanners, handler: Callable[[httpx.Request], httpx.Response] | None = None
    ) -> None:
        process_job(
            cast("sessionmaker[Session]", rows),
            rows.job.id,
            ready,
            runner,
            lambda: httpx.Client(transport=httpx.MockTransport(handler or gh.handler)),
        )

    return run


def token(**changes: Any) -> httpx.Response:
    body = {
        "token": INSTALLATION_TOKEN,
        "expires_at": (datetime.now(UTC) + timedelta(hours=1)).isoformat(),
        "permissions": READ,
        "repository_selection": "selected",
        "repositories": [{"id": 1001}],
    }
    return httpx.Response(201, json={**body, **changes})


def test_a_pull_request_is_read_and_reviewed(
    gh: FakeGitHub, rows: Rows, review: Callable[..., None]
) -> None:
    ended_when_scanning = []

    class Watching(FakeRunner):
        def run(self, head: Snapshot) -> tuple[list[RawScannerResult], Toolchain]:
            ended_when_scanning.append(gh.installation_tokens_ended)
            return super().run(head)

    gh.overrides[TOKENS] = token()
    review(lambda _: Watching(all_ok(_bandit(bandit_issue("B602", 2, LINE)))))
    assert (rows.audit.status, rows.job.state) == ("COMPLETED", "DONE")
    (finding,) = rows.of(FindingRow)
    assert (finding.path, finding.start_line) == ("app.py", 2)
    assert len(rows.of(Report)) == 1 and len(rows.of(ScannerRunRow)) == 3
    assert ended_when_scanning == [1]  # the token is useless before a scanner sees the code


LACKING = {**installation(11, "acme"), "permissions": {"contents": "read", "metadata": "read"}}


@pytest.mark.parametrize(
    ("answers", "reason"),
    [
        (
            {TOKENS: httpx.Response(422), INSTALLED: httpx.Response(200, json=LACKING)},
            "lacks a permission it needs (pull_requests: read)",
        ),
        (
            {
                TOKENS: httpx.Response(403),
                INSTALLED: httpx.Response(200, json=installation(11, "acme", suspended=True)),
            },
            "App is suspended",
        ),
        (
            {
                TOKENS: httpx.Response(422),
                INSTALLED: httpx.Response(200, json=installation(11, "acme")),
            },
            "no longer lets PRISM read this repository",
        ),
        ({TOKENS: httpx.Response(404)}, "no longer lets PRISM read this repository"),
        ({TOKENS: httpx.Response(422), INSTALLED: httpx.Response(502)}, "no longer lets PRISM"),
        ({TOKENS: token(permissions={**READ, "contents": "write"})}, "other rights"),
        ({TOKENS: token(permissions={"metadata": "read"})}, "other rights"),
        ({TOKENS: token(repositories=[{"id": 1001}, {"id": 1002}])}, "other rights"),
        ({TOKENS: token(repository_selection="all", repositories=None)}, "other rights"),
        ({TOKENS: httpx.Response(201, text="<html>")}, "does not understand"),
    ],
)
def test_no_usable_token_fails_at_once_with_its_own_reason(
    gh: FakeGitHub,
    rows: Rows,
    review: Callable[..., None],
    caplog: pytest.LogCaptureFixture,
    answers: dict[str, httpx.Response],
    reason: str,
) -> None:
    gh.overrides |= answers
    with caplog.at_level(logging.DEBUG):
        review()
    assert (rows.audit.status, rows.job.state, rows.credited) == ("FAILED", "DEAD", 1)
    assert reason in (rows.audit.failure_reason or "")
    assert "not reachable" not in (rows.audit.failure_reason or "")
    assert not any(p.startswith("/repos/") for p in gh.api_paths())  # nothing was read
    assert not rows.of(Report) and INSTALLATION_TOKEN not in caplog.text


@pytest.mark.parametrize(
    ("path", "answer", "reason"),
    [
        ("/pulls/7", httpx.Response(403), "refused PRISM permission"),
        (f"/compare/{SHA_B}...{SHA_A}", httpx.Response(403), "refused PRISM permission"),
        (f"/git/trees/{SHA_A}", httpx.Response(404), "or the commit is gone"),
        ("/pulls/7", httpx.Response(401), "no longer lets PRISM"),
        ("/pulls/7", httpx.Response(301), "renamed or moved"),
        ("/pulls/7", httpx.Response(200, text="<html>"), "does not understand"),
    ],
)
def test_a_refused_read_is_not_called_a_network_problem(
    gh: FakeGitHub,
    rows: Rows,
    review: Callable[..., None],
    path: str,
    answer: httpx.Response,
    reason: str,
) -> None:
    gh.overrides[f"/repos/{REPO}{path}"] = answer
    review()
    assert (rows.audit.status, rows.job.state) == ("FAILED", "DEAD")
    assert reason in (rows.audit.failure_reason or "")
    assert gh.installation_tokens_ended == 1  # also when the review fails


def test_a_repository_that_took_over_the_name_is_not_read(
    gh: FakeGitHub, rows: Rows, review: Callable[..., None]
) -> None:
    gh.pull_details[(REPO, 7)]["base"]["repo"] = {"id": 2002}
    review()
    assert rows.audit.status == "FAILED"
    assert "another repository now has this name" in (rows.audit.failure_reason or "")
    assert not any("/git/" in p or "/compare/" in p for p in gh.api_paths())


@pytest.mark.parametrize(
    "path", [TOKENS, f"/repos/{REPO}/pulls/7", f"/repos/{REPO}/git/trees/{SHA_A}"]
)
@pytest.mark.parametrize(
    "limited",
    [
        httpx.Response(429),
        httpx.Response(403, json={"message": "You have exceeded a secondary rate limit."}),
        httpx.Response(403, headers={"retry-after": "120"}),
    ],
)
def test_a_rate_limit_waits_and_costs_no_attempt(
    gh: FakeGitHub, rows: Rows, review: Callable[..., None], path: str, limited: httpx.Response
) -> None:
    gh.overrides[path] = limited
    review()
    assert (rows.audit.status, rows.job.state, rows.job.max_attempts) == ("QUEUED", "READY", 3)
    assert rows.job.not_before is not None
    assert rows.job.not_before > datetime.now(UTC) + timedelta(seconds=50)
    assert rows.credited == 0


@pytest.mark.parametrize("path", [TOKENS, f"/repos/{REPO}/pulls/7"])
@pytest.mark.parametrize("fault", ["dropped connection", "HTTP 502"])
def test_an_outage_is_retried_then_reported_as_one(
    gh: FakeGitHub, rows: Rows, review: Callable[..., None], path: str, fault: str
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path != path:
            return gh.handler(request)
        if fault == "HTTP 502":
            return httpx.Response(502)
        raise httpx.ConnectError("refused", request=request)

    review(handler=handler)
    assert (rows.audit.status, rows.job.state) == ("QUEUED", "READY")
    rows.job.state, rows.job.attempts = "RUNNING", 2
    review(handler=handler)
    assert (rows.audit.status, rows.job.state) == ("FAILED", "DEAD")
    assert rows.audit.failure_reason == "GitHub is not reachable"


@pytest.mark.parametrize(
    ("age", "wait"),
    [
        (timedelta(), timedelta(seconds=30)),
        (timedelta(minutes=5), timedelta(minutes=5)),
        (timedelta(days=2, hours=23), timedelta(minutes=15)),
    ],
)
def test_a_refused_app_key_keeps_the_review_waiting(
    gh: FakeGitHub,
    rows: Rows,
    review: Callable[..., None],
    key_file: Path,
    caplog: pytest.LogCaptureFixture,
    age: timedelta,
    wait: timedelta,
) -> None:
    gh.overrides[TOKENS] = httpx.Response(401, json={"message": "answer-of-github"})
    rows.audit.created_at -= age
    rows.job.attempts = 2  # its last try, which this does not use up
    with caplog.at_level(logging.DEBUG):
        review()
    assert (rows.audit.status, rows.job.state, rows.job.max_attempts) == ("QUEUED", "READY", 3)
    assert rows.audit.failure_reason is None and rows.credited == 0
    assert rows.job.not_before is not None
    assert abs(rows.job.not_before - datetime.now(UTC) - wait) < timedelta(seconds=20)
    # The operator learns what to do, and nothing secret is written down.
    (told,) = [r for r in caplog.records if r.levelno == logging.ERROR]
    assert "sign-in failed" in told.getMessage() and "private key file" in told.getMessage()
    assert "answer-of-github" not in caplog.text and "Bearer" not in caplog.text
    assert key_file.read_text().splitlines()[1] not in caplog.text
    # The key works again.
    gh.overrides[TOKENS] = token()
    rows.job.state, rows.job.attempts = "RUNNING", 3
    review()
    assert (rows.audit.status, rows.job.state) == ("COMPLETED", "DONE")


def test_a_refused_app_key_is_not_waited_for_longer_than_three_days(
    gh: FakeGitHub, rows: Rows, review: Callable[..., None]
) -> None:
    gh.overrides[TOKENS] = httpx.Response(401)
    rows.audit.created_at -= timedelta(days=3, minutes=1)
    review()
    assert (rows.audit.status, rows.job.state, rows.credited) == ("FAILED", "DEAD", 1)
    assert rows.audit.failure_reason == "PRISM could not sign in to GitHub as its App"


def test_other_waits_still_end_after_six_hours(
    gh: FakeGitHub, rows: Rows, review: Callable[..., None]
) -> None:
    gh.overrides[TOKENS] = httpx.Response(429)
    rows.audit.created_at -= timedelta(hours=6, minutes=1)
    review()
    assert (rows.audit.status, rows.job.state) == ("FAILED", "DEAD")


def test_a_token_that_ran_out_while_reading_is_replaced(
    gh: FakeGitHub, rows: Rows, review: Callable[..., None]
) -> None:
    soon = (datetime.now(UTC) + timedelta(minutes=2)).isoformat()
    gh.overrides |= {
        TOKENS: token(expires_at=soon),
        f"/repos/{REPO}/git/trees/{SHA_A}": httpx.Response(401),
    }
    review()
    assert (rows.audit.status, rows.job.state) == ("QUEUED", "READY")


def test_a_review_without_a_single_scan_fails(
    rows: Rows, review: Callable[..., None], caplog: pytest.LogCaptureFixture
) -> None:
    broken = [raw(t, "", exit_code=2, stderr="MARKER") for t in ("bandit", "opengrep", "gitleaks")]
    review(lambda _: FakeRunner(broken))
    assert (rows.audit.status, rows.job.state) == ("QUEUED", "READY")  # tried once more
    assert not rows.of(ScannerRunRow)
    rows.job.state, rows.job.attempts = "RUNNING", 2
    review(lambda _: FakeRunner(broken))
    assert (rows.audit.status, rows.job.state, rows.credited) == ("FAILED", "DEAD", 1)
    assert "nothing was checked" in (rows.audit.failure_reason or "")
    assert not rows.of(Report) and not rows.of(FindingRow) and not rows.audit.is_partial
    assert [r.status for r in rows.of(ScannerRunRow)] == ["FAILED"] * 3  # kept to look into
    last = rows.of(AuditEvent)[-1]
    assert (last.stage, last.state) == ("SCANNING", "FAILED")
    assert "bandit FAILED" in caplog.text and "MARKER" not in caplog.text


def test_one_failed_scanner_still_gives_a_partial_review(
    rows: Rows, review: Callable[..., None]
) -> None:
    results = all_ok(_bandit(bandit_issue("B602", 2, LINE)))
    broken = [raw("opengrep", "", exit_code=2) if r.tool == "opengrep" else r for r in results]
    review(lambda _: FakeRunner(broken))
    assert (rows.audit.status, rows.audit.is_partial) == ("PARTIAL", True)
    (saved,) = rows.of(Report)
    assert "opengrep: FAILED" in saved.report_json["coverage"]["partial_reasons"][0]


@pytest.mark.parametrize(
    ("code", "status", "slug"),
    [
        ("forbidden", 403, "github-permission"),
        ("unreachable", 502, "github-unreachable"),
        ("server", 502, "github-unreachable"),
        ("rate_limited", 503, "github-rate-limited"),
        ("unauthorized", 401, "reauth-required"),
        ("not_found", 404, "not-found"),
        ("malformed", 502, "github-error"),
    ],
)
def test_the_api_names_the_kind_of_problem(code: ErrorCode, status: int, slug: str) -> None:
    problem = github_problem(GitHubApiError("internal text", code=code))
    assert (problem.status, problem.slug) == (status, slug)
    assert "internal text" not in json.dumps([problem.title, problem.detail])


# --- Renewing a person's sign-in ------------------------------------------------------------------


def _renew(answer: httpx.Response | httpx.HTTPError) -> UserTokens:
    def handler(request: httpx.Request) -> httpx.Response:
        if isinstance(answer, httpx.HTTPError):
            raise answer
        return answer

    with httpx.Client(transport=httpx.MockTransport(handler)) as http:
        return refresh_user_token(
            http,
            github_web_url="https://github.com",
            client_id="Iv23liTEST",
            client_secret=SecretStr("client-secret"),
            refresh_token=SecretStr("ghr_old"),
        )


@pytest.mark.parametrize(
    ("answer", "code", "temporary"),
    [
        (httpx.ConnectError("no route"), "unreachable", True),
        (httpx.Response(429, text="slow down"), "server", True),
        (httpx.Response(500, json={"error": "bad_refresh_token"}), "server", True),
        (httpx.Response(503, text="<html>Unicorn!</html>"), "server", True),
        (httpx.Response(200, json={"error": "bad_refresh_token"}), "bad_refresh_token", False),
        (httpx.Response(401, json={}), "other", False),
        (httpx.Response(200, json={}), "malformed", False),
    ],
)
def test_only_a_real_refusal_ends_a_sign_in(
    answer: httpx.Response | httpx.HTTPError, code: str, temporary: bool
) -> None:
    with pytest.raises(GitHubOAuthError) as info:
        _renew(answer)
    assert (info.value.code, info.value.temporary) == (code, temporary)
    assert "ghr_old" not in str(info.value)


@pytest.mark.parametrize(
    ("code", "raised"), [("server", GitHubApiError), ("bad_refresh_token", ReauthRequiredError)]
)
def test_github_trouble_is_not_reported_as_an_ended_sign_in(
    monkeypatch: pytest.MonkeyPatch, code: str, raised: type[Exception]
) -> None:
    """Without a database: the API answers 502 and keeps the person signed in, or asks for a new
    sign-in, depending on what GitHub said."""
    user_id, now = uuid.uuid7(), datetime.now(UTC)
    keys = AuthKeys(session_secret=b"s" * 32, cipher=TokenCipher(b"k" * 32))
    row = MagicMock(
        access_expires_at=now - timedelta(hours=1),
        refresh_expires_at=now + timedelta(days=30),
        refresh_token_enc=keys.cipher.encrypt("ghr_old", context=token_context(user_id, "refresh")),
    )
    db = MagicMock()
    db.get.return_value = row

    def refuse(*_args: object, **_kwargs: object) -> None:
        raise GitHubOAuthError("no", code=code)

    monkeypatch.setattr(github_access, "refresh_user_token", refuse)
    settings = MagicMock(github_app_client_id="Iv23liTEST")
    with pytest.raises(raised):
        github_access.user_access_token(db, keys, settings, MagicMock(), user_id, now)


# --- Signing out and in again, without a database -------------------------------------------------


def _signed_in(db: MagicMock, keys: AuthKeys, user_id: uuid.UUID) -> None:
    token = keys.cipher.encrypt(ACCESS_TOKEN, context=token_context(user_id, "access"))
    db.get.return_value = MagicMock(access_token_enc=token)


@pytest.mark.parametrize("others", [False, True])
@pytest.mark.parametrize("github_answers", [True, False])
def test_the_last_sign_out_ends_the_github_token_after_prism_forgot_it(
    others: bool, github_answers: bool
) -> None:
    user_id, github, db = uuid.uuid7(), FakeGitHub(), MagicMock()
    keys = AuthKeys(session_secret=b"s" * 32, cipher=TokenCipher(b"k" * 32))
    _signed_in(db, keys, user_id)
    db.scalar.return_value = others
    saved_first: list[bool] = []

    def handler(request: httpx.Request) -> httpx.Response:
        saved_first.append(db.commit.called)
        if not github_answers:
            raise httpx.ConnectError("no route")
        return github.handler(request)

    settings = Settings(
        database_url=SecretStr("not-used"),
        github_app_client_id=CLIENT_ID,
        github_app_client_secret=SecretStr("client-secret"),
        _env_file=None,  # type: ignore[call-arg]
    )
    signed_in = MagicMock()
    signed_in.user.id, signed_in.session.id_hash = user_id, "0" * 64
    with httpx.Client(transport=httpx.MockTransport(handler)) as http:
        response = auth.logout(MagicMock(client=None), signed_in, settings, keys, db, http)

    assert response.status_code == 204 and signed_in.session.revoked_at is not None
    assert saved_first == ([] if others else [True])
    assert github.tokens_revoked == ([ACCESS_TOKEN] if github_answers and not others else [])
