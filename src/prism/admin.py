"""Operator commands, run on the server: ``uv run prism-admin <command>``.

There is deliberately no admin web page or admin account: anyone who can run this already has
the database password. Commands that change something are written to the audit log.

    prism-admin workspaces                    list customers, limits and use
    prism-admin activate acme --daily-limit 30 --retention-days 60
    prism-admin suspend acme                  stop new and waiting reviews
    prism-admin delete-workspace acme --yes   erase a customer and all their reviews
    prism-admin metrics --days 30             what happened, for pilot reviews
    prism-admin rotate-tokens                 re-encrypt stored tokens with the current key
    prism-admin purge                         run the retention rules now
"""

import argparse
import json
import sys
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import create_engine, delete, func, select
from sqlalchemy.orm import Session

from prism.api.sessions import token_cipher, token_context
from prism.core.config import Settings, get_settings
from prism.core.crypto import DecryptionError
from prism.db.models import (
    FEEDBACK_RATINGS,
    Audit,
    AuditLogEntry,
    FindingFeedback,
    FindingRow,
    GitHubUserToken,
    Installation,
    LlmCall,
    Repository,
    Workspace,
)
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
            "installed": w.created_at.date().isoformat(),
        }
        for w, count in db.execute(select(Workspace, reviews).order_by(Workspace.login)).all()
    ]


def activate(
    db: Session, login: str, *, daily_limit: int | None, retention_days: int | None
) -> None:
    workspace = _find(db, login)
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


def suspend(db: Session, login: str) -> None:
    workspace = _find(db, login)
    workspace.status = "SUSPENDED"
    _record(db, "workspace.suspend", workspace)


def delete_workspace(db: Session, login: str) -> int:
    """Erase a customer: installations, repositories, reviews, findings and reports."""
    workspace = _find(db, login)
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


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="prism-admin", description="PRISM operator commands")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("workspaces", help="list customers")
    item = commands.add_parser("activate", help="let a customer start reviews")
    item.add_argument("login")
    item.add_argument("--daily-limit", type=int)
    item.add_argument("--retention-days", type=int)
    commands.add_parser("suspend", help="stop a customer's reviews").add_argument("login")
    item = commands.add_parser("delete-workspace", help="erase a customer permanently")
    item.add_argument("login")
    item.add_argument("--yes", action="store_true", help="confirm: this cannot be undone")
    item = commands.add_parser("metrics", help="counts for a pilot review")
    item.add_argument("--days", type=int, default=30)
    item.add_argument("--workspace")
    commands.add_parser("rotate-tokens", help="re-encrypt tokens after changing the key")
    commands.add_parser("purge", help="apply the retention rules now")
    return parser


def run(args: argparse.Namespace, db: Session, settings: Settings) -> Any:
    if args.command == "workspaces":
        return list_workspaces(db)
    if args.command == "activate":
        activate(db, args.login, daily_limit=args.daily_limit, retention_days=args.retention_days)
        return {"activated": args.login}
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
    return purge_expired(db, datetime.now(UTC))


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    settings = get_settings()
    engine = create_engine(settings.database_url.get_secret_value())
    with Session(engine) as db:
        try:
            result = run(args, db, settings)
        except AdminError as exc:
            print(f"prism-admin: {exc}", file=sys.stderr)
            return 1
        db.commit()
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
