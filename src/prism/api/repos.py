"""Installations, repositories and pull requests (API_DESIGN §2.2).

Authorization is checked on every repository-scoped route with ``check_repo_access``. Every
denial is a 404, so users cannot tell whether a repository exists. Cached access older than
the TTL triggers a fresh sync with GitHub before the decision (FR-AUTH-2, FR-AUTH-3 at audit
start comes in Phase 2).
"""

import uuid
from collections.abc import Callable
from datetime import datetime
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Path
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from prism.api.authz import (
    REPO_ACCESS_TTL,
    AccessDecision,
    active_member_of,
    check_repo_access,
)
from prism.api.deps import AuthDep, AuthKeysDep, DbDep, GitHubHttpDep, SettingsDep
from prism.api.github_access import ReauthRequiredError, sync_user_access, user_access_token
from prism.api.problems import ProblemError
from prism.api.schemas import (
    InstallationOut,
    InstallationsResponse,
    PullDetailOut,
    PullFileOut,
    PullsResponse,
    PullSummaryOut,
    RepositoriesResponse,
    RepositoryOut,
    ScopeAssessment,
)
from prism.api.sessions import utcnow
from prism.core.config import Settings
from prism.db.models import Installation, RepoAccess, Repository, WorkspaceMember
from prism.github.rest import GitHubApiError, GitHubRestClient, PullDetail, PullFile, PullSummary

router = APIRouter(prefix="/api", tags=["repositories"])

PYTHON_SUFFIXES = (".py", ".pyi")
MAX_PR_NUMBER = 2**31 - 1


def get_github_client_factory(
    auth: AuthDep, keys: AuthKeysDep, settings: SettingsDep, db: DbDep, http: GitHubHttpDep
) -> Callable[[], GitHubRestClient]:
    """A function that builds a GitHub client with the user's token, only when called."""

    def build() -> GitHubRestClient:
        try:
            token = user_access_token(db, keys, settings, http, auth.user.id, utcnow())
        except ReauthRequiredError as exc:
            raise ProblemError(
                401, "reauth-required", "Sign in with GitHub again", detail=exc.reason
            ) from None
        except GitHubApiError as exc:
            db.rollback()
            raise github_problem(exc) from None
        return GitHubRestClient(
            http,
            api_url=settings.github_api_url,
            api_version=settings.github_api_version,
            token=token,
        )

    return build


ClientFactoryDep = Annotated[Callable[[], GitHubRestClient], Depends(get_github_client_factory)]


def github_problem(exc: GitHubApiError) -> ProblemError:
    if exc.code == "unauthorized":
        return ProblemError(401, "reauth-required", "Sign in with GitHub again")
    if exc.code == "not_found":
        return ProblemError(404, "not-found", "Not found")
    if exc.code == "rate_limited":
        when = exc.retry_at.isoformat() if exc.retry_at else "later"
        return ProblemError(
            503, "github-rate-limited", "GitHub rate limit reached", detail=f"Retry after {when}"
        )
    if exc.code == "forbidden":
        return ProblemError(
            403,
            "github-permission",
            "GitHub did not allow PRISM to read this",
            detail="The PRISM GitHub App needs Contents, Metadata and Pull requests, read-only. "
            "The account's owner can check this in the App's installation settings on GitHub.",
        )
    if exc.code in ("unreachable", "server"):
        return ProblemError(
            502,
            "github-unreachable",
            "GitHub is not reachable or has a problem",
            detail="Try again in a few minutes.",
        )
    return ProblemError(502, "github-error", "GitHub request failed", detail=exc.code)


def check_same_repository(repo: Repository, *pulls: PullSummary) -> None:
    """After a rename, another repository can take over the old name. Its data is not shown."""
    if any(p.base_repo_id not in (None, repo.github_repo_id) for p in pulls):
        raise ProblemError(
            409,
            "repository-renamed",
            "This repository has a new name on GitHub",
            detail="Refresh the repository list and try again.",
        )


def _last_checked(db: Session, user_id: uuid.UUID) -> datetime | None:
    """The oldest check: a sync renews all of them, a webhook makes single ones look old."""
    value: datetime | None = db.scalar(
        select(func.min(RepoAccess.checked_at)).where(RepoAccess.user_id == user_id)
    )
    return value


def ensure_fresh(
    db: Session,
    user_id: uuid.UUID,
    factory: Callable[[], GitHubRestClient],
    settings: Settings,
    *,
    force: bool,
) -> datetime | None:
    now = utcnow()
    checked = _last_checked(db, user_id)
    if force or checked is None or now - checked > REPO_ACCESS_TTL:
        try:
            sync_user_access(
                db, factory(), user_id, now, auto_activate=settings.workspace_auto_activate
            )
        except GitHubApiError as exc:
            db.rollback()
            raise github_problem(exc) from None
        db.commit()
        checked = _last_checked(db, user_id)
    return checked


def viewable_repo(
    db: Session,
    user_id: uuid.UUID,
    repo_id: uuid.UUID,
    factory: Callable[[], GitHubRestClient],
    settings: Settings,
    *,
    minimum: str = "read",
) -> Repository:
    decision = check_repo_access(db, user_id, repo_id, minimum=minimum)
    if decision is AccessDecision.STALE:
        ensure_fresh(db, user_id, factory, settings, force=True)
        decision = check_repo_access(db, user_id, repo_id, minimum=minimum)
    repo = db.get(Repository, repo_id) if decision is AccessDecision.ALLOWED else None
    if repo is None:
        raise ProblemError(404, "not-found", "Not found")
    return repo


@router.get("/installations")
def list_installations(
    auth: AuthDep,
    db: DbDep,
    settings: SettingsDep,
    factory: ClientFactoryDep,
    refresh: bool = False,
) -> InstallationsResponse:
    checked = ensure_fresh(db, auth.user.id, factory, settings, force=refresh)
    rows = db.scalars(
        select(Installation)
        .join(Repository, Repository.installation_id == Installation.id)
        .join(RepoAccess, RepoAccess.repository_id == Repository.id)
        .join(WorkspaceMember, active_member_of(Installation.workspace_id, auth.user.id))
        .where(RepoAccess.user_id == auth.user.id, Installation.removed_at.is_(None))
        .distinct()
        .order_by(Installation.account_login)
    ).all()
    return InstallationsResponse(
        items=[
            InstallationOut(
                id=str(i.id),
                github_installation_id=i.github_installation_id,
                account_login=i.account_login,
                account_type=i.account_type,
                suspended=i.suspended_at is not None,
            )
            for i in rows
        ],
        install_url=_install_url(settings),
        access_checked_at=checked,
    )


@router.get("/repositories")
def list_repositories(
    auth: AuthDep,
    db: DbDep,
    settings: SettingsDep,
    factory: ClientFactoryDep,
    installation_id: uuid.UUID | None = None,
    refresh: bool = False,
) -> RepositoriesResponse:
    checked = ensure_fresh(db, auth.user.id, factory, settings, force=refresh)
    query = (
        select(Repository, RepoAccess.permission)
        .join(RepoAccess, RepoAccess.repository_id == Repository.id)
        .join(Installation, Installation.id == Repository.installation_id)
        .join(WorkspaceMember, active_member_of(Installation.workspace_id, auth.user.id))
        .where(
            RepoAccess.user_id == auth.user.id,
            Installation.suspended_at.is_(None),
            Installation.removed_at.is_(None),
        )
        .order_by(Repository.full_name)
    )
    if installation_id is not None:
        query = query.where(Repository.installation_id == installation_id)
    return RepositoriesResponse(
        items=[
            RepositoryOut(
                id=str(repo.id),
                installation_id=str(repo.installation_id),
                full_name=repo.full_name,
                private=repo.private,
                default_branch=repo.default_branch,
                permission=permission,
                llm_opt_in=repo.llm_opt_in_at is not None,
            )
            for repo, permission in db.execute(query).all()
        ],
        access_checked_at=checked,
    )


@router.get("/repositories/{repo_id}/pulls")
def list_pulls(
    repo_id: uuid.UUID,
    auth: AuthDep,
    db: DbDep,
    settings: SettingsDep,
    factory: ClientFactoryDep,
) -> PullsResponse:
    """Open pull requests, most recently updated first (FR-PR-1)."""
    repo = viewable_repo(db, auth.user.id, repo_id, factory, settings)
    limit = 100
    try:
        pulls = factory().list_open_pulls(repo.full_name, limit=limit)
    except GitHubApiError as exc:
        raise github_problem(exc) from None
    check_same_repository(repo, *pulls)
    return PullsResponse(
        repository_id=str(repo.id),
        full_name=repo.full_name,
        items=[_summary_out(p) for p in pulls],
        truncated=len(pulls) >= limit,
    )


@router.get("/repositories/{repo_id}/pulls/{number}")
def get_pull(
    repo_id: uuid.UUID,
    number: Annotated[int, Path(ge=1, le=MAX_PR_NUMBER)],
    auth: AuthDep,
    db: DbDep,
    settings: SettingsDep,
    factory: ClientFactoryDep,
) -> PullDetailOut:
    """A pull request's changed files, stats and scope assessment (FR-PR-2, FR-PR-3)."""
    repo = viewable_repo(db, auth.user.id, repo_id, factory, settings)
    client = factory()
    try:
        detail = client.get_pull(repo.full_name, number)
        check_same_repository(repo, detail)
        files, truncated = client.list_pull_files(repo.full_name, number)
    except GitHubApiError as exc:
        raise github_problem(exc) from None
    return PullDetailOut(
        **_summary_out(detail).model_dump(),
        repository_id=str(repo.id),
        full_name=repo.full_name,
        changed_files=detail.changed_files,
        additions=detail.additions,
        deletions=detail.deletions,
        commits=detail.commits,
        files=[_file_out(f) for f in files],
        scope=assess_scope(detail, files, truncated=truncated, settings=settings),
    )


def assess_scope(
    detail: PullDetail, files: list[PullFile], *, truncated: bool, settings: Settings
) -> ScopeAssessment:
    """Deterministic scope rules for an audit, from GitHub's own counts."""
    python = sum(1 for f in files if _is_python(f) and f.status != "removed")
    other = sum(1 for f in files if not _is_python(f) and f.status != "removed")
    changed_lines = detail.additions + detail.deletions
    reasons: list[str] = []
    if detail.changed_files > settings.pr_max_changed_files:
        reasons.append(
            f"{detail.changed_files} changed files (limit {settings.pr_max_changed_files})"
        )
    if changed_lines > settings.pr_max_changed_lines:
        reasons.append(f"{changed_lines} changed lines (limit {settings.pr_max_changed_lines})")
    complete = not truncated and len(files) == detail.changed_files
    mode: Literal["full", "language_agnostic_only", "refused_or_scanners_only"]
    if reasons:
        mode = "refused_or_scanners_only"
    elif python == 0:
        mode = "language_agnostic_only"
    else:
        mode = "full"
    return ScopeAssessment(
        python_files_changed=python,
        non_python_files_changed=other,
        changed_lines=changed_lines,
        too_large=bool(reasons),
        too_large_reasons=reasons,
        files_complete=complete,
        files_without_patch=sum(1 for f in files if f.patch is None and f.changes > 0),
        mode_hint=mode,
    )


def _is_python(file: PullFile) -> bool:
    return file.filename.endswith(PYTHON_SUFFIXES)


def _summary_out(pull: PullSummary) -> PullSummaryOut:
    return PullSummaryOut(
        number=pull.number,
        title=pull.title,
        author=pull.author,
        draft=pull.draft,
        head_ref=pull.head_ref,
        base_ref=pull.base_ref,
        head_sha=pull.head_sha,
        base_sha=pull.base_sha,
        updated_at=pull.updated_at,
        html_url=pull.html_url,
    )


def _file_out(file: PullFile) -> PullFileOut:
    return PullFileOut(
        filename=file.filename,
        previous_filename=file.previous_filename,
        status=file.status,
        additions=file.additions,
        deletions=file.deletions,
        is_python=_is_python(file),
        patch_available=file.patch is not None,
    )


def _install_url(settings: Settings) -> str | None:
    slug = settings.github_app_slug
    if not slug:
        return None
    return f"{settings.github_web_url.rstrip('/')}/apps/{slug}/installations/new"
