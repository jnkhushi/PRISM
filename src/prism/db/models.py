"""ORM models. Phase 1: identity, sign-in and repository access (DATA_MODEL §2).

Primary keys are UUIDv7 (time-ordered), generated in Python with ``uuid.uuid7()``.
Secrets are never stored in plain text: session IDs and OAuth ``state`` values as SHA-256
hashes, GitHub user tokens encrypted with AES-256-GCM (``prism.core.crypto.TokenCipher``).
"""

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Identity,
    LargeBinary,
    SmallInteger,
    String,
    Text,
    func,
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


class Installation(Base):
    """One installation of the PRISM GitHub App on a user or organisation account."""

    __tablename__ = "installations"
    __table_args__ = (
        CheckConstraint("account_type IN ('User', 'Organization')", name="account_type"),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid7)
    github_installation_id: Mapped[int] = mapped_column(BigInteger, unique=True, nullable=False)
    account_login: Mapped[str] = mapped_column(String(GITHUB_LOGIN_MAX), nullable=False)
    account_type: Mapped[str] = mapped_column(String(20), nullable=False)
    # Snapshot of the permissions GitHub reports for the installation.
    permissions: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, default=dict, server_default="{}"
    )
    suspended_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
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
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    target_type: Mapped[str | None] = mapped_column(String(32))
    target_id: Mapped[str | None] = mapped_column(String(64))
    ip_prefix: Mapped[str | None] = mapped_column(String(64))
    outcome: Mapped[str] = mapped_column(String(16), nullable=False)
    details: Mapped[dict[str, Any]] = mapped_column(
        "metadata", JSONB, nullable=False, default=dict, server_default="{}"
    )
