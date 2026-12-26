"""Request names, unexpected errors, health checks and the operator's checks."""

import json
import logging
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.orm import Session

from prism.admin import AdminError, check, db_logins
from prism.api.main import create_app
from prism.core.config import Settings
from prism.core.logging import JsonFormatter, request_id
from prism.db.models import Audit, Job, WorkerHeartbeat
from prism.monitoring import queue_status

NOW = datetime(2026, 12, 15, 12, tzinfo=UTC)


def test_an_unexpected_error_is_logged_with_an_id_and_explains_nothing(
    settings: Settings, caplog: pytest.LogCaptureFixture
) -> None:
    app = create_app(settings)

    @app.get("/api/broken")
    def broken() -> None:
        raise RuntimeError("secret detail: table findings, row 7")

    with TestClient(app) as client, caplog.at_level(logging.ERROR, "prism.api"):
        response = client.get("/api/broken?q=private", headers={"X-Request-ID": "forged\nline"})
    name = response.headers["X-Request-ID"]
    assert response.status_code == 500 and name in response.json()["detail"]
    assert "secret detail" not in response.text and "forged" not in name
    (record,) = [r for r in caplog.records if r.name == "prism.api"]
    assert record.exc_info is not None and "private" not in record.getMessage()


def test_each_request_gets_its_own_id(settings: Settings) -> None:
    with TestClient(create_app(settings)) as client:
        names = {client.get("/api/health").headers["X-Request-ID"] for _ in range(3)}
    assert len(names) == 3
    assert request_id.get() is None


def test_log_lines_of_a_request_carry_its_id() -> None:
    record = logging.LogRecord("prism", logging.INFO, "", 0, "hello", None, None)
    token = request_id.set("abc")
    try:
        assert json.loads(JsonFormatter().format(record))["request_id"] == "abc"
    finally:
        request_id.reset(token)
    assert "request_id" not in json.loads(JsonFormatter().format(record))


def _waiting(db: Session, since: datetime) -> Job:
    audit = Audit(
        source="FIXTURE",
        fixture_id="sample-pr-1",
        repository="demo/sample",
        pr_number=1,
        pr_title="t",
        base_sha="a" * 40,
        head_sha="b" * 40,
    )
    db.add(audit)
    db.flush()
    job = Job(audit_id=audit.id, created_at=since)
    db.add(job)
    db.flush()
    return job


def test_queue_status_notices_a_missing_worker_and_a_stuck_queue(
    db: Session, settings: Settings
) -> None:
    assert queue_status(db, settings, NOW) == "no-worker"
    db.add(WorkerHeartbeat(worker_id="w", last_seen_at=NOW))
    db.flush()
    assert queue_status(db, settings, NOW) == "ok"
    job = _waiting(db, NOW - timedelta(minutes=10))
    assert queue_status(db, settings, NOW) == "ok"
    job.created_at = NOW - timedelta(hours=1)
    db.flush()
    assert queue_status(db, settings, NOW) == "queue-stuck"
    job.not_before = NOW + timedelta(minutes=5)  # GitHub asked PRISM to wait
    db.flush()
    assert queue_status(db, settings, NOW) == "ok"
    # The limited role behind the public health address sees the same.
    job.not_before = None
    db.flush()
    db.execute(text("SET LOCAL ROLE prism_api"))
    assert queue_status(db, settings, NOW) == "queue-stuck"
    db.execute(text("RESET ROLE"))


def test_check_lists_what_is_missing(db: Session, settings: Settings) -> None:
    result = check(db, settings, NOW)
    assert result["database_version"] == "ok"
    assert result["worker_and_queue"] == "no-worker"
    assert result["github_sign_in"] == result["support_email"] == "not configured"


def test_database_logins_get_hashed_passwords_and_no_extra_rights(db: Session) -> None:
    with pytest.raises(AdminError, match="PRISM_POSTGRES_API_PASSWORD"):
        db_logins(db, {"PRISM_POSTGRES_API_PASSWORD": "short"})
    chosen = {
        "PRISM_POSTGRES_API_PASSWORD": "a" * 30,
        "PRISM_POSTGRES_WORKER_PASSWORD": "b" * 30,
    }
    assert db_logins(db, chosen) == ["prism_api", "prism_worker"]
    rows = db.execute(
        text(
            "SELECT rolcanlogin, rolsuper, rolbypassrls, rolpassword FROM pg_authid "
            "WHERE rolname IN ('prism_api', 'prism_worker')"
        )
    ).all()
    assert len(rows) == 2
    for can_login, is_super, skips_policies, password in rows:
        assert can_login and not is_super and not skips_policies
        assert password.startswith("SCRAM-SHA-256$") and "aaaa" not in password
