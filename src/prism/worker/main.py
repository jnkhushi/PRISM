"""Review worker (TECH_STACK D-01, D-06): a separate process with a Postgres-backed queue.

Jobs are claimed with ``SELECT ... FOR UPDATE SKIP LOCKED`` and held under a lease that is
renewed at every stage. A job whose lease expired is claimed again, up to ``max_attempts``;
after that the audit is FAILED. The worker never talks to an LLM (O3 pending) and only
reviews fixtures in this milestone (decision D4).

    uv run prism-worker          # poll forever
    uv run prism-worker --once   # process every waiting job, then exit
"""

import argparse
import logging
import os
import socket
import time
import uuid
from collections.abc import Callable
from datetime import UTC, datetime, timedelta

from sqlalchemy import and_, create_engine, or_, select
from sqlalchemy.orm import Session, sessionmaker

from prism.core.config import Settings, get_settings
from prism.core.logging import configure_logging
from prism.db.models import Audit, AuditEvent, FindingRow, Job, Report, ScannerRunRow
from prism.review import report
from prism.review.models import ReviewResult, StageEvent
from prism.review.pipeline import run_review
from prism.review.scanners import DockerScannerRunner, RecordedScannerRunner, ScannerRunner
from prism.review.source import SourceError, load_fixture

log = logging.getLogger("prism.worker")

RunnerFactory = Callable[[Settings], ScannerRunner]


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


def claim_job(session: Session, worker_id: str, lease: timedelta) -> uuid.UUID | None:
    """Claim the oldest runnable job, or None. Exhausted jobs are failed on the way."""
    while True:
        now = utcnow()
        job = session.scalars(
            select(Job)
            .where(
                or_(
                    Job.state == "READY",
                    and_(Job.state == "RUNNING", Job.lease_expires_at < now),
                )
            )
            .order_by(Job.created_at)
            .limit(1)
            .with_for_update(skip_locked=True)
        ).first()
        if job is None:
            session.rollback()
            return None
        if job.attempts >= job.max_attempts:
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


def _persist(session: Session, audit: Audit, result: ReviewResult) -> None:
    for run in result.scanner_runs:
        session.add(
            ScannerRunRow(
                audit_id=audit.id,
                tool=run.tool,
                status=run.status.value,
                payload=run.model_dump(mode="json"),
            )
        )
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
    audit.status = "PARTIAL" if result.is_partial else "COMPLETED"
    audit.is_partial = result.is_partial
    audit.toolchain = result.toolchain.model_dump(mode="json")
    audit.scanner_mode = result.toolchain.scanner_mode
    audit.current_stage = None
    audit.finished_at = utcnow()


def process_job(
    factory: sessionmaker[Session],
    job_id: uuid.UUID,
    settings: Settings,
    runner_factory: RunnerFactory = default_runner,
) -> None:
    lease = timedelta(seconds=settings.job_lease_seconds)
    with factory() as session:
        job = session.get(Job, job_id)
        if job is None:
            return
        audit = session.get(Audit, job.audit_id)
        if audit is None:
            return
        audit_id, attempts, max_attempts = audit.id, job.attempts, job.max_attempts
        audit.status = "RUNNING"
        audit.started_at = audit.started_at or utcnow()
        session.commit()

    def on_event(event: StageEvent) -> None:
        with factory() as events_session:
            events_session.add(
                AuditEvent(
                    audit_id=audit_id,
                    ts=datetime.fromisoformat(event.at),
                    stage=event.stage.value,
                    state=event.state,
                    detail=event.detail[:500],
                )
            )
            running = events_session.get(Audit, audit_id)
            if running is not None:
                running.current_stage = event.stage.value
            claimed = events_session.get(Job, job_id)
            if claimed is not None:
                claimed.lease_expires_at = utcnow() + lease
            events_session.commit()

    try:
        with factory() as session:
            audit = session.get(Audit, audit_id)
            assert audit is not None and audit.fixture_id is not None  # noqa: S101
            source = load_fixture(audit.fixture_id)
            if source.pr.head_sha != audit.head_sha:
                raise SourceError("the fixture content changed after the review was requested")
        result = run_review(source, runner_factory(settings), on_event)
        with factory() as session:
            audit = session.get(Audit, audit_id)
            job = session.get(Job, job_id)
            assert audit is not None and job is not None  # noqa: S101
            _persist(session, audit, result)
            job.state = "DONE"
            session.commit()
    except SourceError as exc:
        with factory() as session:
            _fail_audit(session, audit_id, str(exc))
            job = session.get(Job, job_id)
            if job is not None:
                job.state = "DEAD"
            session.commit()
    except Exception:
        log.exception("review job %s failed", job_id)
        with factory() as session:
            job = session.get(Job, job_id)
            if job is None:
                return
            if attempts >= max_attempts:
                job.state = "DEAD"
                _fail_audit(session, audit_id, "internal error while reviewing")
            else:
                job.state = "READY"
                job.lease_expires_at = None
                queued = session.get(Audit, audit_id)
                if queued is not None:
                    queued.status = "QUEUED"
            session.commit()


def run_until_idle(
    factory: sessionmaker[Session],
    settings: Settings,
    worker_id: str,
    runner_factory: RunnerFactory = default_runner,
) -> int:
    """Process jobs until none is runnable. Returns how many were processed."""
    done = 0
    lease = timedelta(seconds=settings.job_lease_seconds)
    while True:
        with factory() as session:
            job_id = claim_job(session, worker_id, lease)
        if job_id is None:
            return done
        process_job(factory, job_id, settings, runner_factory)
        done += 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="prism-worker")
    parser.add_argument("--once", action="store_true", help="exit when no job is waiting")
    args = parser.parse_args(argv)
    settings = get_settings()
    configure_logging(settings.log_level)
    engine = create_engine(settings.database_url.get_secret_value(), pool_pre_ping=True)
    factory = sessionmaker(engine, expire_on_commit=False)
    worker_id = f"{socket.gethostname()}-{os.getpid()}"[:64]
    log.info("worker %s started (scanner mode %s)", worker_id, settings.scanner_mode)
    while True:
        processed = run_until_idle(factory, settings, worker_id)
        if args.once:
            log.info("processed %d job(s); exiting", processed)
            return 0
        if processed == 0:
            time.sleep(settings.worker_poll_seconds)


if __name__ == "__main__":
    raise SystemExit(main())
