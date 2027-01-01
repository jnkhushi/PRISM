"""API response models: the contract between the API and its clients (including ``prism_ui``).

This module imports only Pydantic and the standard library, so the Streamlit UI can use these
models without importing the database, GitHub or engine code (TECH_STACK D-14).
Strings that came from GitHub (titles, names, file paths) are untrusted: clients must render
them escaped (NFR-SEC-5, NFR-SEC-9).
"""

import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator


class MeUser(BaseModel):
    id: str
    login: str
    name: str | None
    avatar_url: str | None


class MeResponse(BaseModel):
    user: MeUser
    csrf_token: str


class InstallationOut(BaseModel):
    id: str
    github_installation_id: int
    account_login: str
    account_type: str
    suspended: bool


class InstallationsResponse(BaseModel):
    items: list[InstallationOut]
    # Link to install the GitHub App on more accounts; null when the App slug is not set.
    install_url: str | None
    access_checked_at: datetime | None


class RepositoryOut(BaseModel):
    id: str
    installation_id: str
    full_name: str
    private: bool
    default_branch: str
    permission: str
    llm_opt_in: bool


class RepositoriesResponse(BaseModel):
    items: list[RepositoryOut]
    access_checked_at: datetime | None


class AutomaticReviewsIn(BaseModel):
    enabled: bool = Field(strict=True)


class SkippedReviewOut(BaseModel):
    pr_number: int
    reason: str  # an outcome of prism.worker.automatic, e.g. "draft" or "plan-limit"
    at: datetime


class AutomaticReviewsOut(BaseModel):
    enabled: bool
    can_change: bool  # an owner or admin of the workspace
    # Pull requests whose latest change was not reviewed, newest first.
    skipped: list[SkippedReviewOut]


class PullSummaryOut(BaseModel):
    number: int
    title: str
    author: str | None
    draft: bool
    head_ref: str
    base_ref: str
    head_sha: str
    base_sha: str
    updated_at: datetime
    html_url: str


class PullsResponse(BaseModel):
    repository_id: str
    full_name: str
    items: list[PullSummaryOut]
    # True when the list stopped at the page limit; more open PRs may exist.
    truncated: bool


class PullFileOut(BaseModel):
    filename: str
    previous_filename: str | None
    status: str
    additions: int
    deletions: int
    is_python: bool
    # GitHub omits the patch for some files (binary, very large diffs).
    patch_available: bool


class ScopeAssessment(BaseModel):
    """Whether this PR is in scope for an audit (FR-PR-3, NFR-PERF-3). Deterministic."""

    python_files_changed: int
    non_python_files_changed: int
    changed_lines: int
    too_large: bool
    too_large_reasons: list[str]
    # False when GitHub did not return every changed file (it stops at 3000).
    files_complete: bool
    files_without_patch: int
    mode_hint: Literal["full", "language_agnostic_only", "refused_or_scanners_only"]


class PullDetailOut(PullSummaryOut):
    repository_id: str
    full_name: str
    changed_files: int
    additions: int
    deletions: int
    commits: int
    files: list[PullFileOut]
    scope: ScopeAssessment


# --- Reviews (Phase 2 slice) ---------------------------------------------------------------
# These mirror the engine's JSON (prism.review.models) without importing it. Repository text
# inside them (titles, paths, code, diffs) is untrusted and must be rendered escaped.


class FixtureFileOut(BaseModel):
    path: str
    status: str
    additions: int
    deletions: int
    is_python: bool
    diff: str


class FixtureOut(BaseModel):
    fixture_id: str
    repository: str
    number: int
    title: str
    author: str
    base_ref: str
    head_ref: str
    description: str
    base_sha: str
    head_sha: str
    files: list[FixtureFileOut]


class FixturesResponse(BaseModel):
    items: list[FixtureOut]


class AuditCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    # Either the labelled sample, or one pull request in a repository the user can read.
    fixture_id: str | None = Field(default=None, pattern=r"^[a-z0-9-]{1,64}$")
    repository_id: uuid.UUID | None = None
    pr_number: int | None = Field(default=None, ge=1, le=2**31 - 1)

    @model_validator(mode="after")
    def _one_target(self) -> AuditCreate:
        github = self.repository_id is not None and self.pr_number is not None
        partial = (self.repository_id is None) != (self.pr_number is None)
        if partial or github == (self.fixture_id is not None):
            raise ValueError("send fixture_id, or repository_id with pr_number")
        return self


class AuditEventOut(BaseModel):
    seq: int
    at: datetime
    stage: str
    state: str
    detail: str


class ScannerRunOut(BaseModel):
    tool: str
    version: str
    status: str
    exit_code: int | None
    duration_ms: int
    findings: int
    error: str | None = None
    unreadable: list[str] = []


class AuditOut(BaseModel):
    id: str
    source: Literal["FIXTURE", "GITHUB"]
    fixture_id: str | None
    repository_id: str | None = None
    repository: str
    pr_number: int
    pr_title: str
    base_sha: str
    head_sha: str
    merge_base_sha: str | None = None
    status: str  # QUEUED, RUNNING, COMPLETED, PARTIAL, FAILED, CANCELLED
    requested_by_me: bool = True
    automatic: bool = False  # started by a pull request event, not by a person
    can_delete: bool = False
    current_stage: str | None
    is_partial: bool
    failure_reason: str | None
    scanner_mode: str | None
    toolchain: dict[str, Any]
    created_at: datetime
    finished_at: datetime | None
    events: list[AuditEventOut] = []
    scanners: list[ScannerRunOut] = []
    counts: dict[str, int] = {}
    partial_reasons: list[str] = []
    not_checked: list[str] = []
    ignored_suppressions: list[str] = []


class AuditsResponse(BaseModel):
    items: list[AuditOut]


Rating = Literal["CORRECT", "INCORRECT", "UNSURE"]


class EvidenceOut(BaseModel):
    valid: bool
    error: str | None = None
    start_line: int
    end_line: int
    lines: list[tuple[int, str]] = []


class FindingOut(BaseModel):
    model_config = ConfigDict(extra="ignore")

    public_id: str
    category: str
    cwe: str | None
    title: str
    severity: str
    confidence: str
    path: str
    start_line: int
    end_line: int
    introduced: bool
    sources: list[str]
    messages: list[str]
    evidence: EvidenceOut
    status: str  # engine name: VERIFIED, NEEDS_HUMAN_REVIEW, UNCERTAIN, REJECTED
    status_reason: str
    status_explanation: str = ""
    rule_trace: list[str]
    my_feedback: Rating | None = None


class FindingsResponse(BaseModel):
    items: list[FindingOut]


class FeedbackIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rating: Rating


# --- Account and workspace -------------------------------------------------------------------


Role = Literal["OWNER", "ADMIN", "MEMBER"]


class UsageOut(BaseModel):
    """Reviews counted against the plan this month."""

    plan: str
    plan_name: str
    limit: int
    used: int
    remaining: int
    window_start: datetime
    window_end: datetime
    payment_overdue: bool


class WorkspaceOut(BaseModel):
    """A customer account as its members see it."""

    id: str
    login: str
    status: Literal["PENDING", "ACTIVE", "SUSPENDED"]
    my_role: Role
    # False after the GitHub App was uninstalled or suspended.
    connected: bool
    daily_review_limit: int
    reviews_used_today: int
    retention_days: int
    usage: UsageOut


class WorkspacesResponse(BaseModel):
    items: list[WorkspaceOut]


class WorkspaceChange(BaseModel):
    retention_days: int = Field(ge=1, le=365)


class WorkspaceDelete(BaseModel):
    # Typing the account name guards against deleting the wrong workspace.
    confirm_login: str = Field(max_length=64)


class MemberOut(BaseModel):
    user_id: str
    login: str
    role: Role
    removed: bool
    is_me: bool
    joined_at: datetime
    confirmed_at: datetime


class MembersResponse(BaseModel):
    items: list[MemberOut]


class MemberChange(BaseModel):
    """Set a role, or let a removed person back in. GitHub must still give them access."""

    role: Role | None = None
    restore: bool = False


class ActivityOut(BaseModel):
    at: datetime
    action: str
    outcome: str
    actor: str | None
    details: dict[str, str]


class ActivityResponse(BaseModel):
    items: list[ActivityOut]


class SessionOut(BaseModel):
    current: bool
    created_at: datetime
    last_seen_at: datetime


class SessionsResponse(BaseModel):
    items: list[SessionOut]


class PlanOut(BaseModel):
    id: str
    name: str
    monthly_reviews: int
    summary: str
    price: str | None  # None: the operator has not set one
    can_buy: bool


class SubscriptionOut(BaseModel):
    plan: str
    next_plan: str | None
    status: Literal["PENDING", "ACTIVE", "PAST_DUE", "PAUSED", "ENDED"]
    # False for an agreement recorded by the operator: nothing is charged automatically.
    self_service: bool
    period_start: datetime
    period_end: datetime
    cancel_at_period_end: bool


class InvoiceOut(BaseModel):
    reference: str
    status: Literal["PAID", "FAILED", "DUE", "REFUNDED", "PARTIAL"]
    amount_minor: int
    currency: str
    issued_at: datetime


class BillingOut(BaseModel):
    online_payments: bool
    # True: the provider's test mode. Nothing is charged.
    test_mode: bool
    usage: UsageOut
    plans: list[PlanOut]
    subscription: SubscriptionOut | None
    invoices: list[InvoiceOut]
    terms_url: str | None = None
    refund_url: str | None = None


class PlanChoice(BaseModel):
    plan: str = Field(max_length=32)


class LinkOut(BaseModel):
    url: str


class AboutOut(BaseModel):
    """What the help page needs to know about this installation of PRISM."""

    version: str
    support_email: str | None
    reviews_possible: bool
    terms_url: str | None = None
    privacy_url: str | None = None
    refund_url: str | None = None


class DeletedOut(BaseModel):
    deleted_reviews: int


class DisconnectOut(BaseModel):
    # False when GitHub did not confirm it; PRISM's own copy of the token is gone either way.
    revoked_at_github: bool
