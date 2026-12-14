"""API response models: the contract between the API and its clients (including ``prism_ui``).

This module imports only Pydantic and the standard library, so the Streamlit UI can use these
models without importing the database, GitHub or engine code (TECH_STACK D-14).
Strings that came from GitHub (titles, names, file paths) are untrusted: clients must render
them escaped (NFR-SEC-5, NFR-SEC-9).
"""

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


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

    # Only fixture reviews exist until the GitHub App is registered (decision D4).
    fixture_id: str = Field(pattern=r"^[a-z0-9-]{1,64}$")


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


class AuditOut(BaseModel):
    id: str
    source: Literal["FIXTURE", "GITHUB"]
    fixture_id: str | None
    repository: str
    pr_number: int
    pr_title: str
    base_sha: str
    head_sha: str
    status: str  # QUEUED, RUNNING, COMPLETED, PARTIAL, FAILED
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


class FindingsResponse(BaseModel):
    items: list[FindingOut]
