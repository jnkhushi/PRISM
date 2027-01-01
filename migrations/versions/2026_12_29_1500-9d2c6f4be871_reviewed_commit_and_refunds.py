"""remember the reviewed commit, and refunded payments

Revision ID: 9d2c6f4be871
Revises: 3b7e5a90c1d4
Create Date: 2026-12-29 15:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "9d2c6f4be871"
down_revision: str | None = "3b7e5a90c1d4"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("pull_updates", sa.Column("reviewed_sha", sa.String(length=40), nullable=True))
    op.drop_constraint(op.f("ck_invoices_status"), "invoices", type_="check")
    op.create_check_constraint(
        op.f("ck_invoices_status"),
        "invoices",
        "status IN ('PAID', 'FAILED', 'DUE', 'REFUNDED', 'PARTIAL')",
    )


def downgrade() -> None:
    # The older version knows neither state. Both were payments that went through.
    op.execute("UPDATE invoices SET status = 'PAID' WHERE status IN ('REFUNDED', 'PARTIAL')")
    op.drop_constraint(op.f("ck_invoices_status"), "invoices", type_="check")
    op.create_check_constraint(
        op.f("ck_invoices_status"), "invoices", "status IN ('PAID', 'FAILED', 'DUE')"
    )
    op.drop_column("pull_updates", "reviewed_sha")
