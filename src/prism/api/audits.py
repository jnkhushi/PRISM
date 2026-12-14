"""Reviews (API_DESIGN §2.3–2.5), fixture-only in this milestone (decision D4).

The API never runs scanners or the engine: it records the request and queues a job; the
``prism-worker`` process does the work. Every audit is readable only by the user who
requested it; anyone else gets 404, the same as a review that does not exist.
"""

import uuid
from typing import Annotated, Any

from fastapi import APIRouter, Path, Request
from fastapi.responses import JSONResponse, Response
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from prism.api.deps import AuthDep, CsrfAuthDep, DbDep
from prism.api.problems import ProblemError
from prism.api.schemas import (
    AuditCreate,
    AuditEventOut,
    AuditOut,
    AuditsResponse,
    FindingOut,
    FindingsResponse,
    FixtureOut,
    FixturesResponse,
    ScannerRunOut,
)
from prism.api.sessions import record_audit
from prism.db.models import (
    AUDIT_TERMINAL,
    Audit,
    AuditEvent,
    FindingRow,
    Job,
    Report,
    ScannerRunRow,
)
from prism.review.present import finding_payload, fixture_payload, status_counts
from prism.review.source import SourceError, load_fixture

router = APIRouter(prefix="/api", tags=["audits"])

FIXTURE_IDS = ("sample-pr-1",)
AuditId = Annotated[uuid.UUID, Path()]


def _fixture(fixture_id: str) -> dict[str, Any]:
    if fixture_id not in FIXTURE_IDS:
        raise ProblemError(404, "not-found", "Not found")
    try:
        return fixture_payload(fixture_id)
    except SourceError:
        raise ProblemError(404, "not-found", "Not found") from None


@router.get("/fixtures", response_model=FixturesResponse)
def list_fixtures(auth: AuthDep) -> FixturesResponse:
    return FixturesResponse(items=[FixtureOut(**_fixture(f)) for f in FIXTURE_IDS])


@router.get("/fixtures/{fixture_id}", response_model=FixtureOut)
def get_fixture(fixture_id: str, auth: AuthDep) -> FixtureOut:
    return FixtureOut(**_fixture(fixture_id))


def _owned_audit(db: Session, audit_id: uuid.UUID, user_id: uuid.UUID) -> Audit:
    audit = db.get(Audit, audit_id)
    if audit is None or audit.requested_by != user_id:
        raise ProblemError(404, "not-found", "Not found")
    return audit


def _audit_out(db: Session, audit: Audit, *, detail: bool) -> AuditOut:
    out = AuditOut(
        id=str(audit.id),
        source="FIXTURE" if audit.source == "FIXTURE" else "GITHUB",
        fixture_id=audit.fixture_id,
        repository=audit.repository,
        pr_number=audit.pr_number,
        pr_title=audit.pr_title,
        base_sha=audit.base_sha,
        head_sha=audit.head_sha,
        status=audit.status,
        current_stage=audit.current_stage,
        is_partial=audit.is_partial,
        failure_reason=audit.failure_reason,
        scanner_mode=audit.scanner_mode,
        toolchain=audit.toolchain,
        created_at=audit.created_at,
        finished_at=audit.finished_at,
    )
    statuses = db.scalars(select(FindingRow.status).where(FindingRow.audit_id == audit.id)).all()
    out.counts = status_counts(list(statuses))
    if not detail:
        return out
    events = db.scalars(
        select(AuditEvent).where(AuditEvent.audit_id == audit.id).order_by(AuditEvent.id)
    ).all()
    out.events = [
        AuditEventOut(seq=e.id, at=e.ts, stage=e.stage, state=e.state, detail=e.detail)
        for e in events
    ]
    runs = db.scalars(
        select(ScannerRunRow).where(ScannerRunRow.audit_id == audit.id).order_by(ScannerRunRow.id)
    ).all()
    out.scanners = [ScannerRunOut(**r.payload) for r in runs]
    report = db.get(Report, audit.id)
    if report is not None:
        coverage = report.report_json.get("coverage", {})
        out.partial_reasons = list(coverage.get("partial_reasons", []))
        out.not_checked = list(coverage.get("not_checked", []))
        out.ignored_suppressions = list(coverage.get("ignored_suppressions", []))
    return out


@router.post("/audits", status_code=202, response_model=AuditOut)
def create_audit(body: AuditCreate, request: Request, auth: CsrfAuthDep, db: DbDep) -> Any:
    if body.fixture_id not in FIXTURE_IDS:
        raise ProblemError(404, "not-found", "Not found")
    try:
        source = load_fixture(body.fixture_id)
    except SourceError:
        raise ProblemError(404, "not-found", "Not found") from None

    def active() -> Audit | None:
        return db.scalars(
            select(Audit).where(
                Audit.requested_by == auth.user.id,
                Audit.fixture_id == body.fixture_id,
                Audit.head_sha == source.pr.head_sha,
                Audit.status.not_in(AUDIT_TERMINAL),
            )
        ).first()

    existing = active()
    if existing is not None:  # FR-AUD-6: idempotent while a review is in flight
        return JSONResponse(_audit_out(db, existing, detail=False).model_dump(mode="json"), 200)
    audit = Audit(
        requested_by=auth.user.id,
        source="FIXTURE",
        fixture_id=body.fixture_id,
        repository=source.pr.repository,
        pr_number=source.pr.number,
        pr_title=source.pr.title,
        base_sha=source.pr.base_sha,
        head_sha=source.pr.head_sha,
        status="QUEUED",
    )
    db.add(audit)
    try:
        db.flush()
    except IntegrityError:  # a concurrent request created it first
        db.rollback()
        existing = active()
        if existing is None:
            raise
        return JSONResponse(_audit_out(db, existing, detail=False).model_dump(mode="json"), 200)
    db.add(Job(audit_id=audit.id))
    record_audit(
        db,
        "audit.create",
        "success",
        actor_user_id=auth.user.id,
        client_ip=request.client.host if request.client else None,
        details={"audit_id": str(audit.id), "fixture_id": body.fixture_id},
    )
    db.commit()
    return _audit_out(db, audit, detail=False)


@router.get("/audits", response_model=AuditsResponse)
def list_audits(auth: AuthDep, db: DbDep) -> AuditsResponse:
    audits = db.scalars(
        select(Audit)
        .where(Audit.requested_by == auth.user.id)
        .order_by(Audit.created_at.desc())
        .limit(50)
    ).all()
    return AuditsResponse(items=[_audit_out(db, a, detail=False) for a in audits])


@router.get("/audits/{audit_id}", response_model=AuditOut)
def get_audit(audit_id: AuditId, auth: AuthDep, db: DbDep) -> AuditOut:
    return _audit_out(db, _owned_audit(db, audit_id, auth.user.id), detail=True)


@router.get("/audits/{audit_id}/findings", response_model=FindingsResponse)
def list_findings(audit_id: AuditId, auth: AuthDep, db: DbDep) -> FindingsResponse:
    audit = _owned_audit(db, audit_id, auth.user.id)
    rows = db.scalars(
        select(FindingRow).where(FindingRow.audit_id == audit.id).order_by(FindingRow.public_id)
    ).all()
    return FindingsResponse(items=[FindingOut(**finding_payload(r.payload)) for r in rows])


def _report(db: Session, audit_id: uuid.UUID, user_id: uuid.UUID) -> Report:
    audit = _owned_audit(db, audit_id, user_id)
    report = db.get(Report, audit.id)
    if report is None:
        raise ProblemError(409, "report-not-ready", "The review has not finished yet")
    return report


@router.get("/audits/{audit_id}/report.json")
def report_json(audit_id: AuditId, auth: AuthDep, db: DbDep) -> JSONResponse:
    report = _report(db, audit_id, auth.user.id)
    return JSONResponse(
        report.report_json,
        headers={"Content-Disposition": f'attachment; filename="prism-{audit_id}.json"'},
    )


@router.get("/audits/{audit_id}/report.md")
def report_markdown(audit_id: AuditId, auth: AuthDep, db: DbDep) -> Response:
    report = _report(db, audit_id, auth.user.id)
    return Response(
        report.markdown,
        media_type="text/markdown; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="prism-{audit_id}.md"',
            "X-Content-Type-Options": "nosniff",
        },
    )
