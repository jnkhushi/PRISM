"""automatic reviews

Revision ID: 3b7e5a90c1d4
Revises: c41d7be0a9f3
Create Date: 2026-12-28 12:00:00

Off for every repository until an owner or admin switches it on.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "3b7e5a90c1d4"
down_revision: str | None = "c41d7be0a9f3"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

# The same rule as for the other tables that belong to a customer (migration "database roles").
RULE = (
    "current_setting('prism.system', true) = 'on' OR workspace_id IN "
    "(SELECT m.workspace_id FROM workspace_members m "
    "WHERE m.user_id = nullif(current_setting('prism.user_id', true), '')::uuid "
    "AND m.status = 'ACTIVE')"
)


def upgrade() -> None:
    op.add_column("repositories", sa.Column("auto_review_workspace_id", sa.Uuid(), nullable=True))
    op.create_foreign_key(
        op.f("fk_repositories_auto_review_workspace_id_workspaces"),
        "repositories",
        "workspaces",
        ["auto_review_workspace_id"],
        ["id"],
        ondelete="SET NULL",
    )
    op.add_column(
        "audits",
        sa.Column("automatic", sa.Boolean(), server_default=sa.text("false"), nullable=False),
    )
    op.create_table(
        "pull_updates",
        sa.Column("repository_id", sa.Uuid(), nullable=False),
        sa.Column("pr_number", sa.Integer(), nullable=False),
        sa.Column("workspace_id", sa.Uuid(), nullable=False),
        sa.Column("waiting_since", sa.DateTime(timezone=True), nullable=False),
        sa.Column("due_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("attempts", sa.SmallInteger(), server_default="0", nullable=False),
        sa.Column("outcome", sa.String(length=32), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["repository_id"],
            ["repositories.id"],
            name=op.f("fk_pull_updates_repository_id_repositories"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["workspace_id"],
            ["workspaces.id"],
            name=op.f("fk_pull_updates_workspace_id_workspaces"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("repository_id", "pr_number", name=op.f("pk_pull_updates")),
    )
    op.create_index(
        op.f("ix_pull_updates_workspace_id"), "pull_updates", ["workspace_id"], unique=False
    )
    op.create_index(
        op.f("ix_pull_updates_updated_at"), "pull_updates", ["updated_at"], unique=False
    )
    op.create_index(
        "ix_pull_updates_due_at",
        "pull_updates",
        ["due_at"],
        unique=False,
        postgresql_where=sa.text("due_at IS NOT NULL"),
    )
    op.execute("GRANT SELECT, INSERT, UPDATE ON pull_updates TO prism_api")
    op.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON pull_updates TO prism_worker")
    op.execute("ALTER TABLE pull_updates ENABLE ROW LEVEL SECURITY")
    op.execute(f"CREATE POLICY api_tenant ON pull_updates TO prism_api USING ({RULE})")
    op.execute("CREATE POLICY worker_all ON pull_updates TO prism_worker USING (true)")


def downgrade() -> None:
    op.drop_table("pull_updates")  # with its indexes, policies and grants
    op.drop_column("audits", "automatic")
    op.drop_constraint(
        op.f("fk_repositories_auto_review_workspace_id_workspaces"),
        "repositories",
        type_="foreignkey",
    )
    op.drop_column("repositories", "auto_review_workspace_id")
