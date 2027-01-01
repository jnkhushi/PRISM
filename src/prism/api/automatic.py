"""The automatic-review setting of one repository, and why reviews did not start.

Anyone who can read the repository may look. Only an owner or admin of the workspace may change
it, because automatic reviews use up the plan.
"""

import uuid

from fastapi import APIRouter, Request
from sqlalchemy import select

from prism.api.audits import Viewer, ViewerDep
from prism.api.deps import CsrfAuthDep
from prism.api.problems import ProblemError
from prism.api.repos import viewable_repo
from prism.api.schemas import AutomaticReviewsIn, AutomaticReviewsOut, SkippedReviewOut
from prism.api.sessions import record_audit
from prism.api.workspaces import open_workspace
from prism.db.models import Installation, PullUpdate, Repository, WorkspaceMember
from prism.workspaces import role_rank

router = APIRouter(prefix="/api/repositories/{repo_id}/automatic-reviews", tags=["repositories"])

# Outcomes that are no news to anyone: the review exists.
REVIEWED = ("queued", "already-reviewed")
SHOWN = 20


def _open(viewer: Viewer, repo_id: uuid.UUID) -> tuple[Repository, uuid.UUID]:
    repo = viewable_repo(viewer.db, viewer.user_id, repo_id, viewer.factory, viewer.settings)
    workspace_id = viewer.db.scalar(
        select(Installation.workspace_id).where(Installation.id == repo.installation_id)
    )
    if workspace_id is None:
        raise ProblemError(404, "not-found", "Not found")
    return repo, workspace_id


def _out(viewer: Viewer, repo: Repository, workspace_id: uuid.UUID) -> AutomaticReviewsOut:
    skipped = viewer.db.scalars(
        select(PullUpdate)
        .where(
            PullUpdate.repository_id == repo.id,
            PullUpdate.workspace_id == workspace_id,
            PullUpdate.due_at.is_(None),
            PullUpdate.outcome.not_in(REVIEWED),
        )
        .order_by(PullUpdate.updated_at.desc())
        .limit(SHOWN)
    ).all()
    member = viewer.db.get(WorkspaceMember, (workspace_id, viewer.user_id))
    return AutomaticReviewsOut(
        enabled=repo.auto_review_workspace_id == workspace_id,
        can_change=member is not None and role_rank(member.role) >= role_rank("ADMIN"),
        skipped=[
            SkippedReviewOut(pr_number=s.pr_number, reason=s.outcome or "", at=s.updated_at)
            for s in skipped
        ],
    )


@router.get("", response_model=AutomaticReviewsOut)
def show_automatic_reviews(repo_id: uuid.UUID, viewer: ViewerDep) -> AutomaticReviewsOut:
    return _out(viewer, *_open(viewer, repo_id))


@router.put("", response_model=AutomaticReviewsOut)
def set_automatic_reviews(
    repo_id: uuid.UUID,
    body: AutomaticReviewsIn,
    request: Request,
    auth: CsrfAuthDep,
    viewer: ViewerDep,
) -> AutomaticReviewsOut:
    """Applies from the next pull request event on. Nothing older is reviewed."""
    repo, workspace_id = _open(viewer, repo_id)
    open_workspace(viewer, workspace_id, "ADMIN")
    if (repo.auto_review_workspace_id == workspace_id) != body.enabled:
        repo.auto_review_workspace_id = workspace_id if body.enabled else None
        record_audit(
            viewer.db,
            "repository.automatic_reviews",
            "success",
            actor_user_id=viewer.user_id,
            client_ip=request.client.host if request.client else None,
            details={"repository": repo.full_name, "status": "on" if body.enabled else "off"},
            workspace_id=workspace_id,
        )
        viewer.db.commit()
    return _out(viewer, repo, workspace_id)
