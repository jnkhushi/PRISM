"""ORM models. Phase 1: identity and repository access (DATA_MODEL §2 "Identity & access").

``sessions`` and ``github_user_tokens`` are not here yet: how sign-in works depends on the
pending UI decision (React SPA vs Streamlit), and those tables follow from it.

Primary keys are UUIDv7 (time-ordered), generated in Python with ``uuid.uuid7()``.
"""

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    ForeignKey,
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
