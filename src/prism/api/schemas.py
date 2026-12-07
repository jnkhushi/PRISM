"""API response models: the contract between the API and its clients (including ``prism_ui``).

This module imports only Pydantic and the standard library, so the Streamlit UI can use these
models without importing the database, GitHub or engine code (TECH_STACK D-14).
Strings that came from GitHub (titles, names, file paths) are untrusted: clients must render
them escaped (NFR-SEC-5, NFR-SEC-9).
"""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel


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
