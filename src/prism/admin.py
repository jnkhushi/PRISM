"""Operator commands, run on the server: ``uv run prism-admin <command>``.

There is deliberately no admin web page or admin account: anyone who can run this already has
the database password. Commands that change something are written to the audit log.

    prism-admin workspaces                    list customers, limits and use
    prism-admin activate acme --daily-limit 30 --retention-days 60
    prism-admin set-plan acme team --until 2027-03-31    record an agreement paid by invoice
    prism-admin end-plan acme                 back to the evaluation allowance
    prism-admin record-invoice acme INV-1 4900 USD --status PAID
    prism-admin set-role acme alice OWNER     name an organisation's owner, or replace one
    prism-admin suspend acme                  stop new and waiting reviews
    prism-admin delete-workspace acme --yes   erase a customer and all their reviews
    prism-admin metrics --days 30             what happened, for pilot reviews
    prism-admin rotate-tokens                 re-encrypt stored tokens with the current key
    prism-admin purge                         run the retention rules now
    prism-admin check                         what needs attention; exit code 1 if anything does
    prism-admin db-logins                     let the limited database roles sign in
"""

import argparse
import json
import os
import re
import sys
from collections.abc import Mapping
from datetime import UTC, date, datetime, timedelta
from typing import Any

from alembic.config import Config
from alembic.runtime.migration import MigrationContext
from alembic.script import ScriptDirectory
from psycopg import sql
from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from prism.api.sessions import token_cipher, token_context
from prism.billing.plans import PAID_PLANS
from prism.billing.service import is_live, lock_workspace
from prism.billing.usage import entitlement
from prism.core.config import Settings, get_settings
from prism.core.crypto import DecryptionError
from prism.db.engine import make_engine
from prism.db.models import (
    FEEDBACK_RATINGS,
    INVOICE_STATUSES,
    Audit,
    AuditLogEntry,
    FindingFeedback,
    FindingRow,
    GitHubUserToken,
    Installation,
    Invoice,
    LlmCall,
    Repository,
    Subscription,
    User,
    Workspace,
    WorkspaceMember,
)
from prism.monitoring import github_app_health, queue_status
from prism.reviews import lock_jobs
from prism.worker.maintenance import purge_expired


class AdminError(Exception):
    """A command could not be carried out. The message is for the operator."""


def _find(db: Session, login: str) -> Workspace:
    rows = db.scalars(select(Workspace).where(func.lower(Workspace.login) == login.lower())).all()
    if len(rows) != 1:
        raise AdminError(f"{len(rows)} workspaces are named {login!r}; see `workspaces`")
    return rows[0]


def _record(db: Session, action: str, workspace: Workspace, **details: Any) -> None:
    db.add(
        AuditLogEntry(
            action=action,
            outcome="success",
            workspace_id=workspace.id,
            target_type="workspace",
            target_id=str(workspace.id),
            details={"by": "operator", **details},
        )
    )


def list_workspaces(db: Session) -> list[dict[str, Any]]:
    reviews = (
        select(func.count()).where(Audit.workspace_id == Workspace.id).correlate(Workspace)
    ).scalar_subquery()
    return [
        {
            "login": w.login,
            "status": w.status,
            "daily_review_limit": w.daily_review_limit,
            "retention_days": w.retention_days,
            "reviews_kept": count,
            "plan": allowed.plan.id,
            "reviews_this_month": f"{allowed.used} of {allowed.limit}",
            "installed": w.created_at.date().isoformat(),
        }
        for w, count in db.execute(select(Workspace, reviews).order_by(Workspace.login)).all()
        for allowed in [entitlement(db, w, datetime.now(UTC))]
    ]


def activate(
    db: Session,
    login: str,
    *,
    daily_limit: int | None,
    retention_days: int | None,
    monthly_limit: int | None = None,
) -> None:
    workspace = _find(db, login)
    if monthly_limit is not None:
        if monthly_limit < 0:
            raise AdminError("--monthly-limit cannot be negative")
        workspace.monthly_review_limit = monthly_limit
    if daily_limit is not None:
        if daily_limit < 0:
            raise AdminError("--daily-limit cannot be negative")
        workspace.daily_review_limit = daily_limit
    if retention_days is not None:
        if not 1 <= retention_days <= 365:
            raise AdminError("--retention-days must be between 1 and 365")
        workspace.retention_days = retention_days
    workspace.status = "ACTIVE"
    _record(
        db,
        "workspace.activate",
        workspace,
        daily_review_limit=workspace.daily_review_limit,
        retention_days=workspace.retention_days,
    )


def set_plan(db: Session, login: str, plan: str, until: date) -> None:
    """Record an agreement that is paid outside PRISM. It ends by itself after ``until``."""
    workspace = _find(db, login)
    now = datetime.now(UTC)
    end = datetime.combine(until, datetime.min.time(), UTC) + timedelta(days=1)
    if end <= now:
        raise AdminError("--until must not be in the past")
    current = db.get(Subscription, workspace.id, with_for_update=True)
    if is_live(current):
        raise AdminError("this customer has an online subscription; it must end first")
    running = current is not None and current.status == "ACTIVE" and current.period_end > now
    if current is None or not running:
        current = current or Subscription(workspace_id=workspace.id)
        current.period_start = now  # a renewal keeps the day its months start on
        db.add(current)
    current.provider = "manual"
    current.provider_subscription_id = current.provider_customer_id = current.next_plan = None
    current.plan, current.status = plan, "ACTIVE"
    current.period_end, current.updated_at = end, now
    current.cancel_at_period_end, current.past_due_since = True, None
    _record(db, "billing.update", workspace, plan=plan, status="ACTIVE", until=until.isoformat())


def end_plan(db: Session, login: str) -> None:
    workspace = _find(db, login)
    current = db.get(Subscription, workspace.id, with_for_update=True)
    if current is None or current.provider != "manual":
        raise AdminError("there is no recorded agreement; online subscriptions end at the provider")
    current.status, current.updated_at = "ENDED", datetime.now(UTC)
    _record(db, "billing.update", workspace, plan=current.plan, status="ENDED")


def record_invoice(
    db: Session, login: str, reference: str, amount_minor: int, currency: str, status: str
) -> None:
    """Add an invoice sent outside PRISM to the billing history, or change its status."""
    workspace = _find(db, login)
    if amount_minor < 0 or not re.fullmatch(r"[A-Z]{3}", currency):
        raise AdminError("give the amount in the smallest unit (cents, paise) and a currency code")
    found = db.scalars(
        select(Invoice).where(Invoice.provider == "manual", Invoice.reference == reference)
    ).first()
    if found is not None and (found.workspace_id, found.amount_minor, found.currency) != (
        workspace.id, amount_minor, currency,
    ):  # fmt: skip
        raise AdminError("that reference belongs to a different invoice")
    if found is None:
        found = Invoice(
            workspace_id=workspace.id,
            provider="manual",
            reference=reference,
            amount_minor=amount_minor,
            currency=currency,
            issued_at=datetime.now(UTC),
        )
        db.add(found)
    found.status = status
    _record(db, "billing.invoice", workspace, reference=reference, status=status)


def set_role(db: Session, login: str, person: str, role: str) -> None:
    workspace = _find(db, login)
    lock_workspace(db, workspace.id)
    found = db.scalars(
        select(WorkspaceMember)
        .join(User, User.id == WorkspaceMember.user_id)
        .where(
            WorkspaceMember.workspace_id == workspace.id,
            WorkspaceMember.status == "ACTIVE",
            func.lower(User.login) == person.lower(),
        )
    ).all()
    if not found:
        raise AdminError(f"{person!r} is not an active member; they must sign in first")
    if len(found) > 1:
        # GitHub gave a name to somebody else after its first holder changed theirs.
        raise AdminError(
            f"{len(found)} active members are named {person!r}; each must sign in again first"
        )
    found[0].role = role
    _record(db, "member.role", workspace, login=person, role=role)


def suspend(db: Session, login: str) -> None:
    workspace = _find(db, login)
    workspace.status = "SUSPENDED"
    _record(db, "workspace.suspend", workspace)


def delete_workspace(db: Session, login: str) -> int:
    """Erase a customer: installations, repositories, reviews, findings and reports."""
    workspace = _find(db, login)
    lock_jobs(db, Audit.workspace_id == workspace.id)
    current = db.get(Subscription, workspace.id)
    if current and is_live(current) and not current.cancel_at_period_end:
        raise AdminError("cancel the subscription at the payment provider first")
    reviews = (
        db.scalar(select(func.count()).select_from(Audit).where(Audit.workspace_id == workspace.id))
        or 0
    )
    _record(db, "workspace.delete", workspace, reviews=reviews)
    db.execute(delete(Workspace).where(Workspace.id == workspace.id))
    return reviews


def rotate_tokens(db: Session, settings: Settings) -> dict[str, int]:
    """Re-encrypt every stored GitHub token with the current key."""
    cipher = token_cipher(settings)
    counts = {"rotated": 0, "unreadable": 0}
    rows = db.scalars(select(GitHubUserToken).with_for_update()).all()
    for row in rows:
        if row.key_version == cipher.version:
            continue
        try:
            for column, kind in (("access_token_enc", "access"), ("refresh_token_enc", "refresh")):
                blob = getattr(row, column)
                if blob is not None:
                    context = token_context(row.user_id, kind)
                    plain = cipher.decrypt(blob, context=context)
                    setattr(row, column, cipher.encrypt(plain, context=context))
        except DecryptionError:
            # Neither key opens it, so it is useless. The person signs in again.
            db.delete(row)
            counts["unreadable"] += 1
            continue
        row.key_version = cipher.version
        counts["rotated"] += 1
    db.add(AuditLogEntry(action="tokens.rotate", outcome="success", details=dict(counts)))
    return counts


def metrics(db: Session, *, days: int, login: str | None = None) -> dict[str, Any]:
    """Counts from the database for GitHub reviews. Nothing is estimated."""
    since = datetime.now(UTC) - timedelta(days=days)
    scope = [Audit.source == "GITHUB", Audit.created_at >= since]
    if login is not None:
        scope.append(Audit.workspace_id == _find(db, login).id)
    by_status = {
        row[0]: row[1]
        for row in db.execute(
            select(Audit.status, func.count()).where(*scope).group_by(Audit.status)
        ).all()
    }
    seconds = func.extract("epoch", Audit.finished_at - Audit.created_at)
    finished = [*scope, Audit.status.in_(("COMPLETED", "PARTIAL"))]
    median, slowest = db.execute(
        select(func.percentile_cont(0.5).within_group(seconds), func.max(seconds)).where(*finished)
    ).one()
    findings = {
        row[0]: row[1]
        for row in db.execute(
            select(FindingRow.status, func.count())
            .join(Audit, Audit.id == FindingRow.audit_id)
            .where(*scope)
            .group_by(FindingRow.status)
        ).all()
    }
    ratings = dict.fromkeys(FEEDBACK_RATINGS, 0) | {
        row[0]: row[1]
        for row in db.execute(
            select(FindingFeedback.rating, func.count())
            .join(FindingRow, FindingRow.id == FindingFeedback.finding_id)
            .join(Audit, Audit.id == FindingRow.audit_id)
            .where(*scope)
            .group_by(FindingFeedback.rating)
        ).all()
    }
    judged = ratings["CORRECT"] + ratings["INCORRECT"]
    return {
        "days": days,
        "customer": login or "all",
        "reviews_by_status": by_status,
        "people_who_started_reviews": db.scalar(
            select(func.count(func.distinct(Audit.requested_by))).where(*scope)
        ),
        "repositories_reviewed": db.scalar(
            select(func.count(func.distinct(Audit.repository_id))).where(*scope)
        ),
        "connected_repositories": db.scalar(
            select(func.count())
            .select_from(Repository)
            .join(Installation, Installation.id == Repository.installation_id)
        ),
        "seconds_from_request_to_report": {
            "median": float(median) if median is not None else None,
            "slowest": float(slowest) if slowest is not None else None,
        },
        "findings_by_verdict": findings,
        "feedback": ratings,
        # Share of rated findings that people called correct. None until somebody rates one.
        "rated_correct_share": round(ratings["CORRECT"] / judged, 3) if judged else None,
        "llm_spend_usd": str(
            db.scalar(
                select(func.coalesce(func.sum(LlmCall.actual_usd), 0)).where(
                    LlmCall.created_at >= since
                )
            )
        ),
    }


def check(db: Session, settings: Settings, now: datetime) -> dict[str, str]:
    """What an operator looks at first. Every value that is not "ok" needs attention."""
    config = Config()
    config.set_main_option("script_location", "migrations")
    newest = ScriptDirectory.from_config(config).get_current_head()
    current = MigrationContext.configure(db.connection()).get_current_revision()
    day_ago = now - timedelta(days=1)
    states: dict[str, int] = {
        status: count
        for status, count in db.execute(
            select(Audit.status, func.count())
            .where(Audit.created_at >= day_ago)
            .group_by(Audit.status)
        )
    }
    failed, total = states.get("FAILED", 0), sum(states.values())
    overdue = db.scalar(
        select(func.count()).select_from(Subscription).where(Subscription.status == "PAST_DUE")
    )
    key = "unknown: update the database first"
    if current == newest:  # an older one may not have the table yet
        app = github_app_health(db, now)
        key = "ok" if app.status == "healthy" else f"{app.status}: {app.message}"
    return {
        "database_version": "ok" if current == newest else f"{current}, expected {newest}",
        "worker_and_queue": queue_status(db, settings, now),
        "github_app_key": key,
        "reviews_failed_last_24h": f"{failed} of {total}" if failed else "ok",
        "payments_overdue": str(overdue) if overdue else "ok",
        "github_sign_in": "ok" if settings.github_app_client_secret else "not configured",
        "github_webhook": "ok" if settings.github_webhook_secret else "not configured",
        "support_email": "ok" if settings.support_email else "not configured",
    }


# Login role -> the environment variable that holds its password.
DB_LOGINS = {
    "prism_api": "PRISM_POSTGRES_API_PASSWORD",
    "prism_worker": "PRISM_POSTGRES_WORKER_PASSWORD",
}


def db_logins(db: Session, environ: Mapping[str, str]) -> list[str]:
    """Let the limited database roles sign in. Run after every migration; safe to repeat."""
    connection = db.connection().connection.driver_connection
    if connection is None:  # cannot happen for an open session; keeps the type checker honest
        raise AdminError("no database connection")
    for role, variable in DB_LOGINS.items():
        password = environ.get(variable, "")
        if len(password) < 24:
            raise AdminError(f"{variable} must be set, with at least 24 characters")
        # Hashed on this side, so the password itself never reaches the server or its log.
        hashed = connection.pgconn.encrypt_password(
            password.encode(), role.encode(), b"scram-sha-256"
        ).decode()
        connection.execute(
            sql.SQL("ALTER ROLE {} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD {}").format(
                sql.Identifier(role), sql.Literal(hashed)
            )
        )
    return list(DB_LOGINS)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="prism-admin", description="PRISM operator commands")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("workspaces", help="list customers")
    item = commands.add_parser("activate", help="let a customer start reviews")
    item.add_argument("login")
    item.add_argument("--daily-limit", type=int)
    item.add_argument("--monthly-limit", type=int, help="replaces the plan's number")
    item.add_argument("--retention-days", type=int)
    item = commands.add_parser("set-plan", help="record an agreement paid outside PRISM")
    item.add_argument("login")
    item.add_argument("plan", choices=[plan.id for plan in PAID_PLANS])
    item.add_argument("--until", type=date.fromisoformat, required=True, help="last day")
    commands.add_parser("end-plan", help="end a recorded agreement now").add_argument("login")
    item = commands.add_parser("record-invoice", help="add an invoice to the billing history")
    item.add_argument("login")
    item.add_argument("reference")
    item.add_argument("amount_minor", type=int, help="in cents or paise")
    item.add_argument("currency")
    item.add_argument("--status", choices=INVOICE_STATUSES, default="DUE")
    item = commands.add_parser("set-role", help="change a member's role")
    item.add_argument("login")
    item.add_argument("person")
    item.add_argument("role", choices=["OWNER", "ADMIN", "MEMBER"])
    commands.add_parser("suspend", help="stop a customer's reviews").add_argument("login")
    item = commands.add_parser("delete-workspace", help="erase a customer permanently")
    item.add_argument("login")
    item.add_argument("--yes", action="store_true", help="confirm: this cannot be undone")
    item = commands.add_parser("metrics", help="counts for a pilot review")
    item.add_argument("--days", type=int, default=30)
    item.add_argument("--workspace")
    commands.add_parser("rotate-tokens", help="re-encrypt tokens after changing the key")
    commands.add_parser("purge", help="apply the retention rules now")
    commands.add_parser("check", help="what needs attention")
    commands.add_parser("db-logins", help="let the limited database roles sign in")
    return parser


def run(args: argparse.Namespace, db: Session, settings: Settings) -> Any:
    if args.command == "workspaces":
        return list_workspaces(db)
    if args.command == "activate":
        activate(
            db,
            args.login,
            daily_limit=args.daily_limit,
            retention_days=args.retention_days,
            monthly_limit=args.monthly_limit,
        )
        return {"activated": args.login}
    if args.command == "set-plan":
        set_plan(db, args.login, args.plan, args.until)
        return {"plan": args.plan, "until": args.until.isoformat()}
    if args.command == "end-plan":
        end_plan(db, args.login)
        return {"ended": args.login}
    if args.command == "record-invoice":
        record_invoice(
            db, args.login, args.reference, args.amount_minor, args.currency, args.status
        )
        return {"invoice": args.reference, "status": args.status}
    if args.command == "set-role":
        set_role(db, args.login, args.person, args.role)
        return {"person": args.person, "role": args.role}
    if args.command == "suspend":
        suspend(db, args.login)
        return {"suspended": args.login}
    if args.command == "delete-workspace":
        if not args.yes:
            raise AdminError("nothing was deleted; add --yes to erase this customer permanently")
        return {"deleted": args.login, "reviews": delete_workspace(db, args.login)}
    if args.command == "metrics":
        return metrics(db, days=args.days, login=args.workspace)
    if args.command == "rotate-tokens":
        return rotate_tokens(db, settings)
    if args.command == "check":
        return check(db, settings, datetime.now(UTC))
    if args.command == "db-logins":
        return {"can_sign_in": db_logins(db, os.environ)}
    return purge_expired(db, datetime.now(UTC))


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    settings = get_settings()
    engine = make_engine(settings.database_url.get_secret_value())
    with Session(engine) as db:
        try:
            result = run(args, db, settings)
        except AdminError as exc:
            print(f"prism-admin: {exc}", file=sys.stderr)
            return 1
        db.commit()
    print(json.dumps(result, indent=2))
    if args.command == "check":
        return 0 if set(result.values()) == {"ok"} else 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
