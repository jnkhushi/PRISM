"""ORM models: identity, sign-in, repository access (Phase 1) and reviews (DATA_MODEL §2).

Primary keys are UUIDv7 (time-ordered), generated in Python with ``uuid.uuid7()``.
Secrets are never stored in plain text: session IDs and OAuth ``state`` values as SHA-256
hashes, GitHub user tokens encrypted with AES-256-GCM (``prism.core.crypto.TokenCipher``).
"""

import uuid
from datetime import date, datetime
from decimal import Decimal
from typing import Any

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    Date,
    DateTime,
    ForeignKey,
    Identity,
    Index,
    Integer,
    LargeBinary,
    Numeric,
    SmallInteger,
    String,
    Text,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from prism.db.base import Base

# GitHub's own limits: logins are at most 39 characters, "owner/name" at most 140.
GITHUB_LOGIN_MAX = 39
GITHUB_FULL_NAME_MAX = 140

# Repository permission levels as GitHub names them, lowest to highest.
REPO_PERMISSIONS = ("read", "triage", "write", "maintain", "admin")


def _created_at() -> Mapped[datetime]:
    return mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)


class User(Base):
    __tablename__ = "users"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid7)
    github_user_id: Mapped[int] = mapped_column(BigInteger, unique=True, nullable=False)
    login: Mapped[str] = mapped_column(String(GITHUB_LOGIN_MAX), nullable=False)
    name: Mapped[str | None] = mapped_column(String(255))
    avatar_url: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = _created_at()
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


WORKSPACE_STATUSES = ("PENDING", "ACTIVE", "SUSPENDED")


class Workspace(Base):
    """One customer: a GitHub account (organisation or user) that installed the App.

    GitHub decides who belongs to it: a user reaches a workspace only through repositories
    GitHub currently lets them read, so removing someone there removes them here. New
    workspaces are PENDING until the operator activates them (``prism-admin activate``).
    """

    __tablename__ = "workspaces"
    __table_args__ = (
        CheckConstraint("status IN ('PENDING', 'ACTIVE', 'SUSPENDED')", name="status"),
        CheckConstraint("daily_review_limit >= 0", name="daily_review_limit"),
        CheckConstraint("retention_days BETWEEN 1 AND 365", name="retention_days"),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid7)
    # The account's numeric ID: logins can be renamed and later reused by someone else.
    github_account_id: Mapped[int] = mapped_column(BigInteger, unique=True, nullable=False)
    login: Mapped[str] = mapped_column(String(GITHUB_LOGIN_MAX), nullable=False)
    status: Mapped[str] = mapped_column(
        String(16), nullable=False, default="PENDING", server_default="PENDING"
    )
    daily_review_limit: Mapped[int] = mapped_column(
        Integer, nullable=False, default=50, server_default="50"
    )
    # Replaces the plan's monthly number, e.g. for a pilot. NULL: the plan decides.
    monthly_review_limit: Mapped[int | None] = mapped_column(Integer)
    retention_days: Mapped[int] = mapped_column(
        Integer, nullable=False, default=90, server_default="90"
    )
    # Reviews started on ``usage_day``. A counter, so deleting reviews does not reset it.
    usage_day: Mapped[date | None] = mapped_column(Date)
    usage_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    created_at: Mapped[datetime] = _created_at()


WORKSPACE_ROLES = ("MEMBER", "ADMIN", "OWNER")  # lowest to highest


class WorkspaceMember(Base):
    """A person in a customer's workspace, and what they may manage there.

    A role never opens a repository: GitHub alone decides who can read code. It decides who
    may manage people, retention and billing. REMOVED keeps someone out even while GitHub
    still gives them access.
    """

    __tablename__ = "workspace_members"
    __table_args__ = (
        CheckConstraint("role IN ('OWNER', 'ADMIN', 'MEMBER')", name="role"),
        CheckConstraint("status IN ('ACTIVE', 'REMOVED')", name="status"),
    )

    workspace_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), primary_key=True
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), primary_key=True, index=True
    )
    role: Mapped[str] = mapped_column(String(8), nullable=False)
    status: Mapped[str] = mapped_column(
        String(8), nullable=False, default="ACTIVE", server_default="ACTIVE"
    )
    joined_at: Mapped[datetime] = _created_at()
    # When GitHub last confirmed this person can read something in the workspace.
    confirmed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class Installation(Base):
    """One installation of the PRISM GitHub App on a user or organisation account."""

    __tablename__ = "installations"
    __table_args__ = (
        CheckConstraint("account_type IN ('User', 'Organization')", name="account_type"),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid7)
    github_installation_id: Mapped[int] = mapped_column(BigInteger, unique=True, nullable=False)
    # NULL only for rows recorded before workspaces existed; the next sync fills it in.
    workspace_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), index=True
    )
    account_login: Mapped[str] = mapped_column(String(GITHUB_LOGIN_MAX), nullable=False)
    account_type: Mapped[str] = mapped_column(String(20), nullable=False)
    # Snapshot of the permissions GitHub reports for the installation.
    permissions: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, default=dict, server_default="{}"
    )
    suspended_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # Set when the App was uninstalled. Final: GitHub gives a new installation a new ID.
    removed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = _created_at()

    repositories: Mapped[list[Repository]] = relationship(back_populates="installation")


class Repository(Base):
    __tablename__ = "repositories"
    __table_args__ = (
        # An opt-in is only valid with the provider the user acknowledged (NFR-SEC-7).
        CheckConstraint(
            "(llm_opt_in_at IS NULL) = (llm_provider_acknowledged IS NULL)",
            name="llm_opt_in_complete",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid7)
    installation_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("installations.id", ondelete="CASCADE"), index=True, nullable=False
    )
    github_repo_id: Mapped[int] = mapped_column(BigInteger, unique=True, nullable=False)
    full_name: Mapped[str] = mapped_column(String(GITHUB_FULL_NAME_MAX), nullable=False)
    private: Mapped[bool] = mapped_column(nullable=False)
    default_branch: Mapped[str] = mapped_column(String(255), nullable=False)
    llm_opt_in_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    llm_opt_in_by: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    llm_provider_acknowledged: Mapped[str | None] = mapped_column(Text)
    # Which customer switched automatic reviews on. It counts only while the repository belongs to
    # that customer: a transferred repository must not start using the next owner's plan.
    auto_review_workspace_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("workspaces.id", ondelete="SET NULL")
    )
    created_at: Mapped[datetime] = _created_at()

    installation: Mapped[Installation] = relationship(back_populates="repositories")


class RepoAccess(Base):
    """Cached result of GitHub saying "this user can access this repository".

    It is a cache, not the source of truth: rows older than the TTL in
    ``prism.api.authz`` are ignored, and access is re-checked with GitHub when an audit
    starts (FR-AUTH-3).
    """

    __tablename__ = "repo_access"
    __table_args__ = (
        CheckConstraint(
            "permission IN ('read', 'triage', 'write', 'maintain', 'admin')", name="permission"
        ),
    )

    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), primary_key=True
    )
    repository_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("repositories.id", ondelete="CASCADE"), primary_key=True, index=True
    )
    permission: Mapped[str] = mapped_column(String(16), nullable=False)
    checked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class GitHubUserToken(Base):
    """A user's GitHub user-to-server tokens, encrypted. Never returned by any API."""

    __tablename__ = "github_user_tokens"

    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), primary_key=True
    )
    access_token_enc: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    refresh_token_enc: Mapped[bytes | None] = mapped_column(LargeBinary)
    access_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    refresh_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    key_version: Mapped[int] = mapped_column(SmallInteger, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class UserSession(Base):
    """A signed-in browser. Only the SHA-256 hash of the cookie value is stored."""

    __tablename__ = "sessions"

    id_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), index=True, nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class OAuthLoginState(Base):
    """A sign-in that has started but not finished. Single use, expires after 10 minutes."""

    __tablename__ = "oauth_login_states"

    state_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    code_verifier: Mapped[str] = mapped_column(String(128), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), index=True, nullable=False
    )


class AuditLogEntry(Base):
    """Append-only record of security-relevant actions (NFR-SEC-6). No secrets, no code."""

    __tablename__ = "audit_log"

    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    ts: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), index=True, nullable=False
    )
    actor_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    # Whose event it is, so a workspace's admins can see their own and nobody else's.
    workspace_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("workspaces.id", ondelete="SET NULL"), index=True
    )
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    target_type: Mapped[str | None] = mapped_column(String(32))
    target_id: Mapped[str | None] = mapped_column(String(64))
    ip_prefix: Mapped[str | None] = mapped_column(String(64))
    outcome: Mapped[str] = mapped_column(String(16), nullable=False)
    details: Mapped[dict[str, Any]] = mapped_column(
        "metadata", JSONB, nullable=False, default=dict, server_default="{}"
    )


# --- Reviews (Phase 2 slice: fixture audits, decision D4) -----------------------------------

AUDIT_TERMINAL = ("COMPLETED", "PARTIAL", "FAILED", "CANCELLED")


class Audit(Base):
    """One review of one pull request at one pinned head. Fixture audits say so in ``source``."""

    __tablename__ = "audits"
    __table_args__ = (
        CheckConstraint("source IN ('FIXTURE', 'GITHUB')", name="source"),
        # A review of customer code always says whose it is.
        CheckConstraint(
            "(source = 'FIXTURE' AND fixture_id IS NOT NULL AND repository_id IS NULL "
            "AND workspace_id IS NULL) OR (source = 'GITHUB' AND fixture_id IS NULL "
            "AND repository_id IS NOT NULL AND workspace_id IS NOT NULL)",
            name="owner",
        ),
        # FR-AUD-6: one active audit per requester, fixture and head content.
        Index(
            "uq_audits_active",
            "requested_by",
            "fixture_id",
            "head_sha",
            unique=True,
            postgresql_where=text("status NOT IN ('COMPLETED', 'PARTIAL', 'FAILED', 'CANCELLED')"),
        ),
        # The same for GitHub: the whole team shares one active review of a commit.
        Index(
            "uq_audits_active_github",
            "repository_id",
            "pr_number",
            "head_sha",
            unique=True,
            postgresql_where=text("status NOT IN ('COMPLETED', 'PARTIAL', 'FAILED', 'CANCELLED')"),
        ),
        Index("ix_audits_workspace_id_created_at", "workspace_id", "created_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid7)
    # NULL after that person deletes their account: the team keeps its review history.
    requested_by: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), index=True
    )
    workspace_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE")
    )
    repository_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("repositories.id", ondelete="CASCADE"), index=True
    )
    source: Mapped[str] = mapped_column(String(16), nullable=False)
    fixture_id: Mapped[str | None] = mapped_column(String(64))
    repository: Mapped[str] = mapped_column(String(GITHUB_FULL_NAME_MAX), nullable=False)
    pr_number: Mapped[int] = mapped_column(Integer, nullable=False)
    pr_title: Mapped[str] = mapped_column(Text, nullable=False)  # untrusted
    base_sha: Mapped[str] = mapped_column(String(40), nullable=False)
    head_sha: Mapped[str] = mapped_column(String(40), nullable=False)
    merge_base_sha: Mapped[str | None] = mapped_column(String(40))
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="QUEUED")
    current_stage: Mapped[str | None] = mapped_column(String(24))
    is_partial: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    # Started by a pull request event, not by a person. ``requested_by`` alone cannot say this: it
    # is also empty after someone deletes their account.
    automatic: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    failure_reason: Mapped[str | None] = mapped_column(Text)
    scanner_mode: Mapped[str | None] = mapped_column(String(16))
    toolchain: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, default=dict, server_default="{}"
    )
    created_at: Mapped[datetime] = _created_at()
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class Job(Base):
    """Postgres-backed queue entry (TECH_STACK D-06): claimed with SKIP LOCKED, leased."""

    __tablename__ = "jobs"
    __table_args__ = (Index("ix_jobs_state_created_at", "state", "created_at"),)

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid7)
    audit_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("audits.id", ondelete="CASCADE"), unique=True, nullable=False
    )
    # Copied from the audit so the queue can share workers fairly between customers.
    workspace_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE")
    )
    state: Mapped[str] = mapped_column(String(8), nullable=False, default="READY")
    not_before: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))  # retry later
    attempts: Mapped[int] = mapped_column(SmallInteger, nullable=False, default=0)
    max_attempts: Mapped[int] = mapped_column(SmallInteger, nullable=False, default=2)
    lease_owner: Mapped[str | None] = mapped_column(String(64))
    lease_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = _created_at()


class PullUpdate(Base):
    """A pull request that changed, for the worker to look at. One row per pull request.

    ``due_at`` is set while it waits and empty once it was handled; ``outcome`` then says what
    happened. While it waits, ``outcome`` is empty or says why GitHub has to be asked again:
    "rate-limited" or "unreachable". The event is not kept.
    """

    __tablename__ = "pull_updates"
    __table_args__ = (
        Index("ix_pull_updates_due_at", "due_at", postgresql_where=text("due_at IS NOT NULL")),
    )

    repository_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("repositories.id", ondelete="CASCADE"), primary_key=True
    )
    pr_number: Mapped[int] = mapped_column(Integer, primary_key=True)
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), index=True, nullable=False
    )
    # The first event of this wait, so that steady pushes cannot put a review off forever. Once the
    # worker looked, the time of its first look, from which giving up is counted.
    waiting_since: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    due_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    attempts: Mapped[int] = mapped_column(
        SmallInteger, nullable=False, default=0, server_default="0"
    )
    outcome: Mapped[str | None] = mapped_column(String(32))
    # The last commit queued by itself. It outlives the review, so that deleting the review does
    # not make the next event start it again.
    reviewed_sha: Mapped[str | None] = mapped_column(String(40))
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), index=True, nullable=False
    )


class AuditEvent(Base):
    """Stage progress for polling. Holds no code and no secrets."""

    __tablename__ = "audit_events"

    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    audit_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("audits.id", ondelete="CASCADE"), index=True, nullable=False
    )
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    stage: Mapped[str] = mapped_column(String(24), nullable=False)
    state: Mapped[str] = mapped_column(String(16), nullable=False)
    detail: Mapped[str] = mapped_column(String(500), nullable=False, default="")


class ScannerRunRow(Base):
    __tablename__ = "scanner_runs"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid7)
    audit_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("audits.id", ondelete="CASCADE"), index=True, nullable=False
    )
    tool: Mapped[str] = mapped_column(String(32), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    payload: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)  # engine ScannerRun


class FindingRow(Base):
    """A final finding. ``payload`` is the engine's Finding; the columns are for filtering."""

    __tablename__ = "findings"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid7)
    audit_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("audits.id", ondelete="CASCADE"), index=True, nullable=False
    )
    public_id: Mapped[str] = mapped_column(String(32), nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False)
    severity: Mapped[str] = mapped_column(String(10), nullable=False)
    category: Mapped[str] = mapped_column(String(40), nullable=False)
    path: Mapped[str] = mapped_column(Text, nullable=False)
    start_line: Mapped[int] = mapped_column(Integer, nullable=False)
    introduced: Mapped[bool] = mapped_column(Boolean, nullable=False)
    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    payload: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)


FEEDBACK_RATINGS = ("CORRECT", "INCORRECT", "UNSURE")


class FindingFeedback(Base):
    """What a person said about a finding. It never changes the verdict."""

    __tablename__ = "finding_feedback"
    __table_args__ = (
        CheckConstraint("rating IN ('CORRECT', 'INCORRECT', 'UNSURE')", name="rating"),
    )

    finding_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("findings.id", ondelete="CASCADE"), primary_key=True
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), primary_key=True
    )
    rating: Mapped[str] = mapped_column(String(16), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class WorkerHeartbeat(Base):
    """When each worker last looked for work. Old rows mean a worker stopped."""

    __tablename__ = "worker_heartbeats"

    worker_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class GitHubAppStatus(Base):
    """Whether GitHub accepted the App's key the last time the worker used it. One row, no secret.

    ``problem`` is one of PRISM's own words, never a message of GitHub's.
    """

    __tablename__ = "github_app_status"
    __table_args__ = (
        CheckConstraint("id = 1", name="single"),
        CheckConstraint(
            "(state = 'OK' AND problem IS NULL) OR (state = 'FAILED' AND problem IS NOT NULL)",
            name="state",
        ),
    )

    id: Mapped[int] = mapped_column(SmallInteger, primary_key=True, autoincrement=False)
    state: Mapped[str] = mapped_column(String(8), nullable=False)
    problem: Mapped[str | None] = mapped_column(String(16))
    checked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class LlmCall(Base):
    """Spending ledger for model calls: cost and sizes only, never prompts or code.

    No code path creates these rows today: model calls are disabled until decision O3.
    """

    __tablename__ = "llm_calls"
    __table_args__ = (
        CheckConstraint("state IN ('RESERVED', 'SETTLED')", name="state"),
        CheckConstraint("(state = 'SETTLED') = (actual_usd IS NOT NULL)", name="settled"),
        CheckConstraint("reserved_usd > 0", name="reserved_usd"),
        Index("ix_llm_calls_user_id_created_at", "user_id", "created_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid7)
    # Kept when the review or person is deleted: money already spent still counts.
    audit_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("audits.id", ondelete="SET NULL"), index=True
    )
    user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    purpose: Mapped[str] = mapped_column(String(32), nullable=False)
    model: Mapped[str] = mapped_column(String(64), nullable=False)
    state: Mapped[str] = mapped_column(String(8), nullable=False, default="RESERVED")
    reserved_usd: Mapped[Decimal] = mapped_column(Numeric(12, 6), nullable=False)
    actual_usd: Mapped[Decimal | None] = mapped_column(Numeric(12, 6))
    input_tokens: Mapped[int | None] = mapped_column(Integer)
    output_tokens: Mapped[int | None] = mapped_column(Integer)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    settled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class Report(Base):
    __tablename__ = "reports"

    audit_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("audits.id", ondelete="CASCADE"), primary_key=True
    )
    report_json: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    markdown: Mapped[str] = mapped_column(Text, nullable=False)
    manifest: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    generated_at: Mapped[datetime] = _created_at()


# --- Plans, usage and billing (prism.billing) ---------------------------------------------------

SUBSCRIPTION_STATUSES = ("PENDING", "ACTIVE", "PAST_DUE", "PAUSED", "ENDED")


class Subscription(Base):
    """What a workspace pays for. A copy of the payment provider's answer, never of a webhook."""

    __tablename__ = "subscriptions"
    __table_args__ = (
        CheckConstraint(
            "status IN ('PENDING', 'ACTIVE', 'PAST_DUE', 'PAUSED', 'ENDED')", name="status"
        ),
        CheckConstraint("period_end > period_start", name="period"),
    )

    workspace_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), primary_key=True
    )
    # "manual" is an agreement the operator recorded, e.g. a pilot paid by bank transfer.
    provider: Mapped[str] = mapped_column(String(16), nullable=False)
    provider_subscription_id: Mapped[str | None] = mapped_column(String(128), unique=True)
    provider_customer_id: Mapped[str | None] = mapped_column(String(128))
    plan: Mapped[str] = mapped_column(String(32), nullable=False)
    next_plan: Mapped[str | None] = mapped_column(String(32))  # a downgrade waiting to apply
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    period_start: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    period_end: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    cancel_at_period_end: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    past_due_since: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


INVOICE_STATUSES = ("DUE", "PAID", "FAILED", "REFUNDED", "PARTIAL")


class Invoice(Base):
    """One payment or attempt, for the billing history. Holds no card or bank details."""

    __tablename__ = "invoices"
    __table_args__ = (
        CheckConstraint(
            "status IN ('PAID', 'FAILED', 'DUE', 'REFUNDED', 'PARTIAL')", name="status"
        ),
        CheckConstraint("amount_minor >= 0", name="amount_minor"),
        Index("uq_invoices_provider_reference", "provider", "reference", unique=True),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid7)
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), index=True, nullable=False
    )
    provider: Mapped[str] = mapped_column(String(16), nullable=False)
    reference: Mapped[str] = mapped_column(String(128), nullable=False)
    # PARTIAL: some of it was refunded. ``amount_minor`` is always what was charged.
    status: Mapped[str] = mapped_column(String(8), nullable=False)
    amount_minor: Mapped[int] = mapped_column(BigInteger, nullable=False)  # cents, paise
    currency: Mapped[str] = mapped_column(String(3), nullable=False)
    issued_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class UsageRecord(Base):
    """One review counted against a plan. Deleting the review does not remove it."""

    __tablename__ = "usage_records"
    __table_args__ = (Index("ix_usage_records_workspace_id_at", "workspace_id", "at"),)

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid7)
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    audit_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("audits.id", ondelete="SET NULL"), unique=True
    )
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    # Given back: the review failed, or was cancelled before any work was done.
    credited_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class WebhookDelivery(Base):
    """A webhook that was already handled, so a repeat does nothing. The body is not kept."""

    __tablename__ = "webhook_deliveries"

    source: Mapped[str] = mapped_column(String(16), primary_key=True)  # github, or a provider
    delivery_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    event: Mapped[str] = mapped_column(String(64), nullable=False)
    received_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), index=True, nullable=False
    )
