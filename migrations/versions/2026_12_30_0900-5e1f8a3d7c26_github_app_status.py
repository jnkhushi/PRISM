"""remember whether GitHub accepts the App's key

Revision ID: 5e1f8a3d7c26
Revises: 9d2c6f4be871
Create Date: 2026-12-30 09:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "5e1f8a3d7c26"
down_revision: str | None = "9d2c6f4be871"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "github_app_status",
        sa.Column("id", sa.SmallInteger(), autoincrement=False, nullable=False),
        sa.Column("state", sa.String(length=8), nullable=False),
        sa.Column("problem", sa.String(length=16), nullable=True),
        sa.Column("checked_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("id = 1", name=op.f("ck_github_app_status_single")),
        sa.CheckConstraint(
            "(state = 'OK' AND problem IS NULL) OR (state = 'FAILED' AND problem IS NOT NULL)",
            name=op.f("ck_github_app_status_state"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_github_app_status")),
    )
    # About PRISM itself, not about a customer, so no row-level security.
    op.execute("GRANT SELECT ON github_app_status TO prism_api")
    op.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON github_app_status TO prism_worker")


def downgrade() -> None:
    op.drop_table("github_app_status")
