"""Operator commands, key rotation, request limits, health checks and production settings."""

import json
import logging
import sys
import threading
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from github_fake import ACCESS_TOKEN, sign_in
from pydantic import SecretStr, ValidationError
from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker

from prism import admin
from prism.api.main import create_app
from prism.api.ratelimit import MAX_KEYS, RateLimiter
from prism.api.sessions import token_cipher, token_context
from prism.core.config import Settings
from prism.core.crypto import generate_key
from prism.core.logging import JsonFormatter
from prism.db.models import (
    Audit,
    AuditLogEntry,
    FindingFeedback,
    FindingRow,
    GitHubUserToken,
    Installation,
    Repository,
    User,
    WorkerHeartbeat,
    Workspace,
)
from prism.worker import main as worker
from prism.worker.main import run_until_idle


def _customer(db: Session, login: str, number: int) -> tuple[Workspace, Audit]:
    workspace = Workspace(github_account_id=number, login=login)
    db.add(workspace)
    db.flush()
    install = Installation(
        github_installation_id=number,
        workspace_id=workspace.id,
        account_login=login,
        account_type="Organization",
    )
    db.add(install)
    db.flush()
    repo = Repository(
        installation_id=install.id,
        github_repo_id=number,
        full_name=f"{login}/app",
        private=True,
        default_branch="main",
    )
    user = User(github_user_id=number, login=f"{login}-dev")
    db.add_all([repo, user])
    db.flush()
    now = datetime.now(UTC)
    audit = Audit(
        requested_by=user.id,
        workspace_id=workspace.id,
        repository_id=repo.id,
        source="GITHUB",
        repository=repo.full_name,
        pr_number=1,
        pr_title="t",
        base_sha="b" * 40,
        head_sha="a" * 40,
        status="COMPLETED",
        created_at=now,
        finished_at=now + timedelta(seconds=40),
    )
    db.add(audit)
    db.flush()
    finding = FindingRow(
        audit_id=audit.id,
        public_id="PRISM-AAAA-001",
        status="UNCERTAIN",
        severity="LOW",
        category="X",
        path="a.py",
        start_line=1,
        introduced=True,
        fingerprint="f" * 64,
        payload={},
    )
    db.add(finding)
    db.flush()
    db.add(
        FindingFeedback(finding_id=finding.id, user_id=user.id, rating="CORRECT", updated_at=now)
    )
    db.flush()
    return workspace, audit


def _run(db: Session, settings: Settings, *argv: str) -> object:
    return admin.run(admin._parser().parse_args(list(argv)), db, settings)


def test_activate_sets_limits_and_is_recorded(db: Session, settings: Settings) -> None:
    workspace, _ = _customer(db, "acme", 1)
    assert workspace.status == "PENDING"
    _run(db, settings, "activate", "ACME", "--daily-limit", "5", "--retention-days", "30")
    assert (workspace.status, workspace.daily_review_limit, workspace.retention_days) == (
        "ACTIVE",
        5,
        30,
    )
    db.flush()
    entry = db.scalars(select(AuditLogEntry)).one()
    assert (entry.action, entry.target_id) == ("workspace.activate", str(workspace.id))
    _run(db, settings, "suspend", "acme")
    assert workspace.status == "SUSPENDED"


@pytest.mark.parametrize(
    "argv",
    [
        ("activate", "nobody"),
        ("activate", "acme", "--retention-days", "0"),
        ("activate", "acme", "--daily-limit", "-1"),
        ("delete-workspace", "acme"),
    ],
)
def test_bad_commands_change_nothing(
    db: Session, settings: Settings, argv: tuple[str, ...]
) -> None:
    workspace, _ = _customer(db, "acme", 1)
    with pytest.raises(admin.AdminError):
        _run(db, settings, *argv)
    assert db.get(Workspace, workspace.id) is not None and workspace.status == "PENDING"


def test_deleting_a_customer_erases_only_that_customer(db: Session, settings: Settings) -> None:
    _customer(db, "acme", 1)
    other, kept = _customer(db, "other", 2)
    assert _run(db, settings, "delete-workspace", "acme", "--yes") == {
        "deleted": "acme",
        "reviews": 1,
    }
    assert db.scalars(select(Workspace.id)).all() == [other.id]
    assert db.scalars(select(Audit.id)).all() == [kept.id]
    for table in (Installation, Repository, FindingRow, FindingFeedback):
        assert db.scalar(select(func.count()).select_from(table)) == 1


def test_metrics_are_counted_per_customer(db: Session, settings: Settings) -> None:
    _customer(db, "acme", 1)
    _customer(db, "other", 2)
    data = admin.metrics(db, days=7, login="acme")
    assert data["reviews_by_status"] == {"COMPLETED": 1}
    assert data["findings_by_verdict"] == {"UNCERTAIN": 1}
    assert data["seconds_from_request_to_report"] == {"median": 40.0, "slowest": 40.0}
    assert data["rated_correct_share"] == 1.0
    assert admin.metrics(db, days=7)["reviews_by_status"] == {"COMPLETED": 2}
    assert len(admin.list_workspaces(db)) == 2


def test_metrics_without_feedback_claim_nothing(db: Session, settings: Settings) -> None:
    assert admin.metrics(db, days=7)["rated_correct_share"] is None


# --- Key rotation --------------------------------------------------------------------------------


def test_tokens_survive_a_key_rotation(db: Session, auth_settings: Settings) -> None:
    user = User(github_user_id=1, login="alice")
    lost = User(github_user_id=2, login="lost")
    db.add_all([user, lost])
    db.flush()
    old = token_cipher(auth_settings)
    for person, blob in (
        (user, old.encrypt(ACCESS_TOKEN, context=token_context(user.id, "access"))),
        (lost, b"x" * 60),
    ):
        db.add(
            GitHubUserToken(
                user_id=person.id,
                access_token_enc=blob,
                key_version=old.version,
                updated_at=datetime.now(UTC),
            )
        )
    db.flush()
    rotated = auth_settings.model_copy(
        update={
            "token_encryption_key": SecretStr(generate_key()),
            "token_encryption_key_previous": auth_settings.token_encryption_key,
            "token_encryption_key_version": 2,
        }
    )
    assert admin.rotate_tokens(db, rotated) == {"rotated": 1, "unreadable": 1}
    db.flush()
    (row,) = db.scalars(select(GitHubUserToken)).all()
    # The old key can now be removed: the new one alone opens the token.
    new_only = token_cipher(rotated.model_copy(update={"token_encryption_key_previous": None}))
    context = token_context(user.id, "access")
    assert new_only.decrypt(row.access_token_enc, context=context) == ACCESS_TOKEN
    assert row.key_version == 2
    assert admin.rotate_tokens(db, rotated) == {"rotated": 0, "unreadable": 0}


# --- Limits, health, production ------------------------------------------------------------


def test_rate_limiter_counts_per_key_and_resets() -> None:
    now = [0.0]
    limiter = RateLimiter(2, clock=lambda: now[0])
    assert [limiter.allow("a") for _ in range(3)] == [True, True, False]
    assert limiter.allow("b")
    now[0] = 60.0
    assert limiter.allow("a")


def test_rate_limiter_memory_is_bounded() -> None:
    limiter = RateLimiter(1)
    for n in range(MAX_KEYS + 50):
        limiter.allow(str(n))
    assert len(limiter._windows) == MAX_KEYS


def test_signed_in_requests_are_limited(client: TestClient) -> None:
    sign_in(client)
    client.app.state.user_limiter = RateLimiter(2)  # type: ignore[attr-defined]
    assert [client.get("/api/me").status_code for _ in range(3)] == [200, 200, 429]


def test_sign_in_attempts_are_limited_per_address(client: TestClient) -> None:
    client.app.state.login_limiter = RateLimiter(1)  # type: ignore[attr-defined]
    assert client.get("/api/auth/github/login").status_code == 302
    assert client.get("/api/auth/github/callback").status_code == 429


def test_responses_are_never_cached(client: TestClient) -> None:
    headers = client.get("/api/health").headers
    assert headers["Cache-Control"] == "no-store"
    assert headers["X-Content-Type-Options"] == "nosniff"


def test_api_description_is_hidden_in_production(settings: Settings) -> None:
    for environment, expected in (("development", 200), ("production", 404)):
        app = create_app(settings.model_copy(update={"environment": environment}))
        with TestClient(app) as client:
            assert client.get("/api/docs").status_code == expected
            assert client.get("/api/openapi.json").status_code == expected


def test_lease_must_outlive_a_scan() -> None:
    with pytest.raises(ValidationError, match="JOB_LEASE"):
        Settings(
            database_url="postgresql+psycopg://x:y@localhost/z",  # type: ignore[arg-type]
            scanner_timeout_seconds=1800,
            _env_file=None,  # type: ignore[call-arg]
        )


SAFE = {
    "PRISM_ENVIRONMENT": "production",
    "PRISM_DATABASE_URL": "postgresql+psycopg://x:y@localhost/z",
    "PRISM_SESSION_SECRET": "a" * 43,
    "PRISM_TOKEN_ENCRYPTION_KEY": "b" * 43,
    "PRISM_TOKEN_ENCRYPTION_KEY_PREVIOUS": "",
    "PRISM_UI_BASE_URL": "https://prism.example.com",
    "PRISM_GITHUB_OAUTH_REDIRECT_URL": "https://prism.example.com/api/auth/github/callback",
}


@pytest.mark.parametrize(
    ("name", "value"),
    [
        (None, None),
        ("SESSION_COOKIE_SECURE", "false"),
        ("WORKSPACE_AUTO_ACTIVATE", "true"),
        ("SCANNER_MODE", "recorded"),
        ("UI_BASE_URL", "http://prism.example.com"),
        ("SESSION_SECRET", "generate-me"),
        ("SESSION_SECRET", "b" * 43),
        ("SESSION_SECRET", "a" * 50),  # long enough, but not 32 bytes: nobody could sign in
        ("TOKEN_ENCRYPTION_KEY", "not!a!key!" * 5),
        ("TOKEN_ENCRYPTION_KEY_PREVIOUS", "cut-off-when-it-was-copied"),
        ("GITHUB_WEBHOOK_SECRET", "short"),
    ],
)
def test_production_refuses_unsafe_settings(
    monkeypatch: pytest.MonkeyPatch, name: str | None, value: str | None
) -> None:
    for key, safe in SAFE.items():
        monkeypatch.setenv(key, safe)
    if name is None or value is None:
        assert Settings(_env_file=None).token_encryption_key_previous is None  # type: ignore[call-arg]
        return
    monkeypatch.setenv(f"PRISM_{name}", value)
    with pytest.raises(ValidationError, match="unsafe production settings"):
        Settings(_env_file=None)  # type: ignore[call-arg]


def test_json_logs_are_valid_and_scrubbed() -> None:
    token = "ghp_" + "A" * 36
    try:
        raise RuntimeError(f"failed with {token}")
    except RuntimeError:
        info = sys.exc_info()
    record = logging.LogRecord("x", logging.ERROR, "f", 1, 'say "%s"\nnext', (token,), info)
    line = JsonFormatter().format(record)
    entry = json.loads(line)
    assert token not in line and "\n" not in line
    assert entry["message"] == 'say "[REDACTED]"\nnext' and "RuntimeError" in entry["exception"]


def test_unknown_review_ids_do_not_reveal_anything(client: TestClient) -> None:
    sign_in(client)
    assert client.get(f"/api/audits/{uuid.uuid4()}").status_code == 404


def test_worker_finishes_and_exits_when_asked_to_stop(db: Session, settings: Settings) -> None:
    factory = sessionmaker(bind=db.connection(), join_transaction_mode="create_savepoint")
    stop = threading.Event()
    stop.set()
    assert run_until_idle(factory, settings, "w", stop=stop) == 0
    assert db.scalar(select(func.count()).select_from(WorkerHeartbeat)) == 0  # took no new work


@pytest.mark.parametrize("moment", ["beat", "start_due_reviews"])
def test_worker_asked_to_stop_meanwhile_takes_no_review(
    monkeypatch: pytest.MonkeyPatch, settings: Settings, moment: str
) -> None:
    stop = threading.Event()
    taken: list[str] = []
    for step in ("beat", "start_due_reviews"):
        monkeypatch.setattr(
            worker, step, lambda *_, step=step: stop.set() if step == moment else None
        )
    monkeypatch.setattr(worker, "claim_job", lambda *_: taken.append("review"))
    assert run_until_idle(sessionmaker(), settings, "w", stop=stop) == 0
    assert stop.is_set() and taken == []
