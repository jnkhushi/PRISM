"""Reviews (API_DESIGN §2.3–2.5) of the labelled sample and of GitHub pull requests.

The API never runs scanners or the engine: it records the request and queues a job; the
``prism-worker`` process does the work. Reviews that start by themselves are queued by the worker
(``prism.worker.automatic``).

Who may read a review (``Viewer.readable_audit`` is the only way to load one):

- a sample review: the person who started it;
- a GitHub review: anyone GitHub currently lets read that repository, while the repository
  still belongs to the same customer. Access is re-checked with GitHub every 10 minutes.

Everyone else gets 404, the same as for a review that does not exist.

Both kinds use the operator's worker, so starting one needs an activated workspace. For the sample
any one the person belongs to will do; reports that already exist stay readable without it.
"""

import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Path, Request
from fastapi.responses import JSONResponse, Response
from sqlalchemy import and_, exists, func, or_, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from prism.api.authz import (
    REPO_ACCESS_TTL,
    AccessDecision,
    active_member_of,
    check_repo_access,
)
from prism.api.deps import AuthDep, CsrfAuthDep, DbDep, SettingsDep
from prism.api.problems import ProblemError
from prism.api.repos import (
    ClientFactoryDep,
    check_same_repository,
    ensure_fresh,
    github_problem,
    viewable_repo,
)
from prism.api.schemas import (
    AuditCreate,
    AuditEventOut,
    AuditOut,
    AuditsResponse,
    FeedbackIn,
    FindingOut,
    FindingsResponse,
    FixtureOut,
    FixturesResponse,
    ScannerRunOut,
)
from prism.api.sessions import record_audit, utcnow
from prism.billing.usage import LimitReachedError, count_review, credit_review, take_review
from prism.core.config import Settings
from prism.db.models import (
    AUDIT_TERMINAL,
    Audit,
    AuditEvent,
    FindingFeedback,
    FindingRow,
    Installation,
    Job,
    RepoAccess,
    Report,
    Repository,
    ScannerRunRow,
    Workspace,
    WorkspaceMember,
)
from prism.github.fetch import MAX_CHANGED_FILES
from prism.github.rest import GitHubApiError, GitHubRestClient
from prism.review.present import finding_payload, fixture_payload, status_counts
from prism.review.source import SourceError, load_fixture
from prism.reviews import delete_reviews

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


def _same_owner(db: Session, audit: Audit) -> bool:
    """False once a repository moved to another account: its history does not move with it."""
    workspace_id = db.scalar(
        select(Installation.workspace_id)
        .join(Repository, Repository.installation_id == Installation.id)
        .where(Repository.id == audit.repository_id)
    )
    return workspace_id is not None and workspace_id == audit.workspace_id


@dataclass(frozen=True)
class Viewer:
    """The signed-in user, with what is needed to ask GitHub about their access."""

    db: Session
    user_id: uuid.UUID
    factory: Callable[[], GitHubRestClient]
    settings: Settings

    def readable_audit(self, audit_id: uuid.UUID) -> Audit:
        audit = self.db.get(Audit, audit_id)
        if audit is None:
            raise ProblemError(404, "not-found", "Not found")
        if audit.repository_id is None:
            if audit.requested_by != self.user_id:
                raise ProblemError(404, "not-found", "Not found")
            return audit
        viewable_repo(self.db, self.user_id, audit.repository_id, self.factory, self.settings)
        if not _same_owner(self.db, audit):
            raise ProblemError(404, "not-found", "Not found")
        return audit

    def may_manage(self, audit: Audit) -> bool:
        """Cancel or delete: the person who started it, or an admin of the repository."""
        if audit.requested_by == self.user_id:
            return True
        return audit.repository_id is not None and (
            check_repo_access(self.db, self.user_id, audit.repository_id, minimum="admin")
            is AccessDecision.ALLOWED
        )


def get_viewer(
    auth: AuthDep, db: DbDep, factory: ClientFactoryDep, settings: SettingsDep
) -> Viewer:
    return Viewer(db=db, user_id=auth.user.id, factory=factory, settings=settings)


ViewerDep = Annotated[Viewer, Depends(get_viewer)]


def _audit_out(viewer: Viewer, audit: Audit, *, detail: bool) -> AuditOut:
    db = viewer.db
    out = AuditOut(
        id=str(audit.id),
        source="FIXTURE" if audit.source == "FIXTURE" else "GITHUB",
        fixture_id=audit.fixture_id,
        repository_id=str(audit.repository_id) if audit.repository_id else None,
        repository=audit.repository,
        pr_number=audit.pr_number,
        pr_title=audit.pr_title,
        base_sha=audit.base_sha,
        head_sha=audit.head_sha,
        merge_base_sha=audit.merge_base_sha,
        requested_by_me=audit.requested_by == viewer.user_id,
        automatic=audit.automatic,
        can_delete=viewer.may_manage(audit),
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
def create_audit(
    body: AuditCreate, request: Request, auth: CsrfAuthDep, viewer: ViewerDep
) -> AuditOut | JSONResponse:
    if body.fixture_id is not None:
        audit = _fixture_audit(body.fixture_id, auth.user.id)
        _require_active_workspace(viewer)
    else:
        assert body.repository_id is not None and body.pr_number is not None  # noqa: S101
        audit = _github_audit(viewer, body.repository_id, body.pr_number)
    return _enqueue(viewer, audit, request)


def _fixture_audit(fixture_id: str, user_id: uuid.UUID) -> Audit:
    if fixture_id not in FIXTURE_IDS:
        raise ProblemError(404, "not-found", "Not found")
    try:
        source = load_fixture(fixture_id)
    except SourceError:
        raise ProblemError(404, "not-found", "Not found") from None
    return Audit(
        requested_by=user_id,
        source="FIXTURE",
        fixture_id=fixture_id,
        repository=source.pr.repository,
        pr_number=source.pr.number,
        pr_title=source.pr.title,
        base_sha=source.pr.base_sha,
        head_sha=source.pr.head_sha,
        status="QUEUED",
    )


def _require_active_workspace(viewer: Viewer) -> None:
    """Refuse a sample unless GitHub recently confirmed the person in an activated workspace.

    It says only that there is one. Which one a sample is for is not known, and not chosen here.
    """
    confirmed = _last_confirmed(viewer)
    if confirmed is None or utcnow() - confirmed > REPO_ACCESS_TTL:
        ensure_fresh(
            viewer.db,
            viewer.user_id,
            viewer.factory,
            viewer.settings,
            force=confirmed is not None,
        )
        confirmed = _last_confirmed(viewer)
    if confirmed is None or utcnow() - confirmed > REPO_ACCESS_TTL:
        raise ProblemError(
            403,
            "workspace-not-active",
            "The sample review needs an activated workspace",
            detail="The PRISM operator activates each account before its first review.",
        )


def _last_confirmed(viewer: Viewer) -> datetime | None:
    """When GitHub last confirmed this person as a member of any activated workspace."""
    value: datetime | None = viewer.db.scalar(
        select(func.max(WorkspaceMember.confirmed_at))
        .join(Workspace, Workspace.id == WorkspaceMember.workspace_id)
        .where(
            WorkspaceMember.user_id == viewer.user_id,
            WorkspaceMember.status == "ACTIVE",
            Workspace.status == "ACTIVE",
        )
    )
    return value


def _github_audit(viewer: Viewer, repository_id: uuid.UUID, number: int) -> Audit:
    """Check everything that can refuse a review before any of it is queued."""
    db, settings = viewer.db, viewer.settings
    repo = viewable_repo(db, viewer.user_id, repository_id, viewer.factory, settings)
    workspace = db.scalar(
        select(Workspace)
        .join(Installation, Installation.workspace_id == Workspace.id)
        .where(Installation.id == repo.installation_id)
    )
    if workspace is None or workspace.status != "ACTIVE":
        raise ProblemError(
            403,
            "workspace-not-active",
            "This account is not active yet",
            detail="The PRISM operator activates each account before its first review.",
        )
    if not settings.github_reviews_possible:
        raise ProblemError(
            503, "github-app-not-configured", "This server cannot read pull requests yet"
        )
    try:
        # Asked with the user's own token, so this is also a live check of their access.
        pull = viewer.factory().get_pull(repo.full_name, number)
    except GitHubApiError as exc:
        raise github_problem(exc) from None
    check_same_repository(repo, pull)
    if pull.state != "open":
        raise ProblemError(409, "pull-not-open", "This pull request is closed")
    if pull.changed_files > MAX_CHANGED_FILES:
        raise ProblemError(
            422,
            "pull-too-large",
            "This pull request is too large to review",
            detail=f"{pull.changed_files} changed files; the limit is {MAX_CHANGED_FILES}.",
        )
    return Audit(
        requested_by=viewer.user_id,
        workspace_id=workspace.id,
        repository_id=repo.id,
        source="GITHUB",
        repository=repo.full_name,
        pr_number=pull.number,
        pr_title=pull.title,
        base_sha=pull.base_sha,
        head_sha=pull.head_sha,
        status="QUEUED",
    )


def _active_twin(db: Session, audit: Audit) -> Audit | None:
    """A review of the same commit that has not finished (FR-AUD-6)."""
    if audit.repository_id is None:
        same = (Audit.requested_by == audit.requested_by, Audit.fixture_id == audit.fixture_id)
    else:
        same = (Audit.repository_id == audit.repository_id, Audit.pr_number == audit.pr_number)
    return db.scalars(
        select(Audit).where(
            *same, Audit.head_sha == audit.head_sha, Audit.status.not_in(AUDIT_TERMINAL)
        )
    ).first()


def _take_review(db: Session, workspace_id: uuid.UUID) -> None:
    """Check the daily safety limit and the plan. The row lock stops two requests racing."""
    workspace = db.get(Workspace, workspace_id, with_for_update=True, populate_existing=True)
    if workspace is None:
        raise ProblemError(404, "not-found", "Not found")
    try:
        take_review(db, workspace, utcnow())
    except LimitReachedError as exc:
        raise _limit_problem(exc, workspace) from None


def _limit_problem(exc: LimitReachedError, workspace: Workspace) -> ProblemError:
    if exc.allowed is None:
        return ProblemError(
            429,
            "review-limit",
            "Daily review limit reached",
            detail=f"{workspace.daily_review_limit} reviews per day (UTC). It resets at midnight.",
        )
    if exc.code == "payment-overdue":
        return ProblemError(
            402,
            "payment-overdue",
            "New reviews are paused until the payment goes through",
            detail="An owner can fix it under Plan and billing. Existing reviews stay readable.",
        )
    return ProblemError(
        402,
        "plan-limit",
        f"All {exc.allowed.limit} reviews in the {exc.allowed.plan.name} plan are used",
        detail=f"The next ones are available from {exc.allowed.window_end:%d %B %Y} (UTC).",
    )


def _take_over(viewer: Viewer, audit: Audit) -> bool:
    """A person asked for a review that had started by itself. From now on it is theirs, so a
    newer push does not replace it. False if it ended in the meantime."""
    taken = viewer.db.scalar(
        update(Audit)
        .where(Audit.id == audit.id, Audit.automatic, Audit.status.not_in(AUDIT_TERMINAL))
        .values(automatic=False, requested_by=viewer.user_id)
        .returning(Audit.id)
    )
    viewer.db.commit()
    if taken is None:  # it ended, or someone else took it over
        status = viewer.db.scalar(select(Audit.status).where(Audit.id == audit.id))
        if status is None or status in AUDIT_TERMINAL:
            return False
    viewer.db.refresh(audit)
    return True


def _enqueue(viewer: Viewer, audit: Audit, request: Request) -> AuditOut | JSONResponse:
    db = viewer.db

    def existing_response() -> JSONResponse | None:
        twin = _active_twin(db, audit)
        if twin is None or (twin.automatic and not _take_over(viewer, twin)):
            return None
        return JSONResponse(_audit_out(viewer, twin, detail=False).model_dump(mode="json"), 200)

    if (response := existing_response()) is not None:
        return response
    try:
        if audit.workspace_id is not None:
            _take_review(db, audit.workspace_id)
        db.add(audit)
        db.flush()
        if audit.workspace_id is not None:
            count_review(db, audit.workspace_id, audit.id, utcnow())
    except ProblemError:
        db.rollback()
        raise
    except IntegrityError:  # a concurrent request created it first
        db.rollback()
        if (response := existing_response()) is not None:
            return response
        raise
    db.add(Job(audit_id=audit.id, workspace_id=audit.workspace_id))
    details = {"audit_id": str(audit.id)}
    if audit.fixture_id is not None:
        details["fixture_id"] = audit.fixture_id
    else:
        details |= {"repository_id": str(audit.repository_id), "pr": str(audit.pr_number)}
    _log(viewer, request, "audit.create", details, audit)
    db.commit()
    return _audit_out(viewer, audit, detail=False)


def _log(
    viewer: Viewer, request: Request, action: str, details: dict[str, str], audit: Audit
) -> None:
    if audit.workspace_id is not None:
        details = {**details, "repository": audit.repository, "pr": str(audit.pr_number)}
    record_audit(
        viewer.db,
        action,
        "success",
        actor_user_id=viewer.user_id,
        client_ip=request.client.host if request.client else None,
        details=details,
        workspace_id=audit.workspace_id,
    )


@router.get("/audits", response_model=AuditsResponse)
def list_audits(viewer: ViewerDep, repository_id: uuid.UUID | None = None) -> AuditsResponse:
    """The user's sample reviews and every review of a repository they can read now."""
    db, user_id = viewer.db, viewer.user_id
    if db.scalar(select(exists().where(RepoAccess.user_id == user_id))):
        ensure_fresh(db, user_id, viewer.factory, viewer.settings, force=False)
    readable = (
        select(Repository.id)
        .join(RepoAccess, RepoAccess.repository_id == Repository.id)
        .join(Installation, Installation.id == Repository.installation_id)
        .join(WorkspaceMember, active_member_of(Installation.workspace_id, user_id))
        .where(
            RepoAccess.user_id == user_id,
            RepoAccess.checked_at >= utcnow() - REPO_ACCESS_TTL,
            Installation.removed_at.is_(None),
            Installation.suspended_at.is_(None),
            Installation.workspace_id == Audit.workspace_id,
        )
        .correlate(Audit)
    )
    mine = and_(Audit.source == "FIXTURE", Audit.requested_by == user_id)
    query = select(Audit).where(or_(mine, Audit.repository_id.in_(readable)))
    if repository_id is not None:
        query = query.where(Audit.repository_id == repository_id)
    audits = db.scalars(query.order_by(Audit.created_at.desc(), Audit.id.desc()).limit(50)).all()
    return AuditsResponse(items=[_audit_out(viewer, a, detail=False) for a in audits])


@router.get("/audits/{audit_id}", response_model=AuditOut)
def get_audit(audit_id: AuditId, viewer: ViewerDep) -> AuditOut:
    return _audit_out(viewer, viewer.readable_audit(audit_id), detail=True)


def _managed_audit(viewer: Viewer, audit_id: uuid.UUID) -> Audit:
    audit = viewer.readable_audit(audit_id)
    if not viewer.may_manage(audit):
        raise ProblemError(
            403, "not-allowed", "Only the person who started it or a repository admin can do this"
        )
    return audit


@router.post("/audits/{audit_id}/cancel", response_model=AuditOut)
def cancel_audit(
    audit_id: AuditId, request: Request, auth: CsrfAuthDep, viewer: ViewerDep
) -> AuditOut:
    """Stop a review. The worker notices at its next stage and writes nothing more."""
    audit = _managed_audit(viewer, audit_id)
    db = viewer.db
    # The worker locks the job before it writes, so take the same lock in the same order.
    job = db.scalars(select(Job).where(Job.audit_id == audit.id).with_for_update()).first()
    db.refresh(audit)
    if audit.status in AUDIT_TERMINAL:
        raise ProblemError(409, "already-finished", "This review has already finished")
    audit.status = "CANCELLED"
    audit.current_stage = None
    audit.finished_at = utcnow()
    if job is not None and job.state == "READY":
        job.state = "DONE"
    if audit.started_at is None:
        credit_review(db, audit.id, utcnow())  # no work was done
    _log(viewer, request, "audit.cancel", {"audit_id": str(audit.id)}, audit)
    db.commit()
    return _audit_out(viewer, audit, detail=True)


@router.delete("/audits/{audit_id}", status_code=204)
def delete_audit(
    audit_id: AuditId, request: Request, auth: CsrfAuthDep, viewer: ViewerDep
) -> Response:
    """Permanently delete a review with its findings, evidence and reports."""
    audit = _managed_audit(viewer, audit_id)
    delete_reviews(viewer.db, Audit.id == audit.id)
    _log(viewer, request, "audit.delete", {"audit_id": str(audit_id)}, audit)
    viewer.db.commit()
    return Response(status_code=204)


@router.get("/audits/{audit_id}/findings", response_model=FindingsResponse)
def list_findings(audit_id: AuditId, viewer: ViewerDep) -> FindingsResponse:
    audit = viewer.readable_audit(audit_id)
    rows = viewer.db.execute(
        select(FindingRow.payload, FindingFeedback.rating)
        .outerjoin(
            FindingFeedback,
            and_(
                FindingFeedback.finding_id == FindingRow.id,
                FindingFeedback.user_id == viewer.user_id,
            ),
        )
        .where(FindingRow.audit_id == audit.id)
        .order_by(FindingRow.public_id)
    ).all()
    return FindingsResponse(
        items=[FindingOut(**finding_payload(payload), my_feedback=mine) for payload, mine in rows]
    )


@router.put("/audits/{audit_id}/findings/{public_id}/feedback", status_code=204)
def rate_finding(
    audit_id: AuditId,
    public_id: Annotated[str, Path(max_length=32)],
    body: FeedbackIn,
    auth: CsrfAuthDep,
    viewer: ViewerDep,
) -> Response:
    """Record what the user thinks of a finding. The verdict stays as the rules decided it."""
    audit = viewer.readable_audit(audit_id)
    finding_id = viewer.db.scalar(
        select(FindingRow.id).where(
            FindingRow.audit_id == audit.id, FindingRow.public_id == public_id
        )
    )
    if finding_id is None:
        raise ProblemError(404, "not-found", "Not found")
    values = {"rating": body.rating, "updated_at": utcnow()}
    viewer.db.execute(
        pg_insert(FindingFeedback)
        .values(finding_id=finding_id, user_id=viewer.user_id, **values)
        .on_conflict_do_update(index_elements=["finding_id", "user_id"], set_=values)
    )
    viewer.db.commit()
    return Response(status_code=204)


def _report(viewer: Viewer, audit_id: uuid.UUID) -> Report:
    audit = viewer.readable_audit(audit_id)
    report = viewer.db.get(Report, audit.id)
    if report is None:
        raise ProblemError(409, "report-not-ready", "The review has not finished yet")
    return report


@router.get("/audits/{audit_id}/report.json")
def report_json(audit_id: AuditId, viewer: ViewerDep) -> JSONResponse:
    report = _report(viewer, audit_id)
    return JSONResponse(
        report.report_json,
        headers={"Content-Disposition": f'attachment; filename="prism-{audit_id}.json"'},
    )


@router.get("/audits/{audit_id}/report.md")
def report_markdown(audit_id: AuditId, viewer: ViewerDep) -> Response:
    report = _report(viewer, audit_id)
    return Response(
        report.markdown,
        media_type="text/markdown; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="prism-{audit_id}.md"',
            "X-Content-Type-Options": "nosniff",
        },
    )
