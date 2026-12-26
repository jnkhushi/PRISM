"""Database roles with least privilege, and row-level security.

Revision ID: c41d7be0a9f3
Revises: 8fbd1389856e
Create Date: 2026-12-15 03:30:00

``prism_api`` and ``prism_worker`` cannot sign in until ``prism-admin db-logins`` gives them
passwords. The owner of the tables (migrations, ``prism-admin``, local development) is not
limited by these policies.
"""

from collections.abc import Sequence

from alembic import op

revision: str = "c41d7be0a9f3"
down_revision: str | None = "8fbd1389856e"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

READ = "SELECT"
ADD = "SELECT, INSERT"
EDIT = "SELECT, INSERT, UPDATE"
ALL = "SELECT, INSERT, UPDATE, DELETE"

API_GRANTS = {
    "users": ALL,
    "workspaces": ALL,
    "workspace_members": ALL,
    "installations": ALL,
    "repositories": ALL,
    "repo_access": ALL,
    "github_user_tokens": ALL,
    "sessions": ALL,
    "oauth_login_states": ALL,
    "audit_log": ADD,  # history cannot be rewritten through the API
    "audits": ALL,
    "jobs": EDIT,
    "audit_events": READ,  # results are written by the worker only
    "scanner_runs": READ,
    "findings": READ,
    "reports": READ,
    "finding_feedback": EDIT,
    "worker_heartbeats": READ,
    "llm_calls": READ,
    "subscriptions": EDIT,
    "invoices": EDIT,
    "usage_records": EDIT,
    "webhook_deliveries": ADD,
}

SYSTEM = "current_setting('prism.system', true) = 'on'"
ME = "nullif(current_setting('prism.user_id', true), '')::uuid"
MEMBER = (  # constants only: no outside value is ever part of this SQL
    "workspace_id IN (SELECT m.workspace_id FROM workspace_members m "  # noqa: S608
    f"WHERE m.user_id = {ME} AND m.status = 'ACTIVE')"
)
# Policies apply inside this subquery too: only reviews this person may see are in it.
MY_REVIEW = "audit_id IN (SELECT a.id FROM audits a)"

POLICIES = {
    "audits": f"{SYSTEM} OR (source = 'FIXTURE' AND requested_by = {ME}) OR {MEMBER}",
    "jobs": MY_REVIEW,
    "audit_events": MY_REVIEW,
    "scanner_runs": MY_REVIEW,
    "findings": MY_REVIEW,
    "reports": MY_REVIEW,
    "finding_feedback": f"user_id = {ME}",
    "llm_calls": f"user_id = {ME}",
    "github_user_tokens": f"{SYSTEM} OR user_id = {ME}",
    "subscriptions": f"{SYSTEM} OR {MEMBER}",
    "invoices": f"{SYSTEM} OR {MEMBER}",
    "usage_records": f"{SYSTEM} OR {MEMBER}",
}


def upgrade() -> None:
    for role in ("prism_api", "prism_worker"):
        # Roles belong to the whole server, so another PRISM database may have made them.
        op.execute(
            f"DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '{role}') "
            f"THEN CREATE ROLE {role} NOLOGIN; END IF; END $$"
        )
        op.execute(f"GRANT USAGE ON SCHEMA public TO {role}")
    for table, rights in API_GRANTS.items():
        op.execute(f"GRANT {rights} ON {table} TO prism_api")
        op.execute(f"GRANT {ALL} ON {table} TO prism_worker")
    for table, rule in POLICIES.items():
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"CREATE POLICY api_tenant ON {table} TO prism_api USING ({rule})")
        op.execute(f"CREATE POLICY worker_all ON {table} TO prism_worker USING (true)")


def downgrade() -> None:
    for table in POLICIES:
        op.execute(f"DROP POLICY api_tenant ON {table}")
        op.execute(f"DROP POLICY worker_all ON {table}")
        op.execute(f"ALTER TABLE {table} DISABLE ROW LEVEL SECURITY")
    for role in ("prism_api", "prism_worker"):
        for table in API_GRANTS:
            op.execute(f"REVOKE ALL ON {table} FROM {role}")
        op.execute(f"REVOKE USAGE ON SCHEMA public FROM {role}")
    # The roles stay: another database on the same server may use them.
