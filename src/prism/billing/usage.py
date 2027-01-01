"""How many reviews a workspace may still start, and counting the ones it did.

Rules, in order:

- a paid plan that is up to date gives that plan's monthly reviews;
- a failed payment changes nothing for ``PAYMENT_GRACE``, then stops new reviews. Reading
  existing reviews, exporting and deleting always stay possible;
- no plan, or an ended one, gives the evaluation allowance;
- the operator can set another monthly number for one workspace (a pilot, for example).

A month runs from the day the plan started, or is the calendar month (UTC) without a plan.
A review that fails, or is cancelled before it starts, is given back.
"""

import calendar
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Literal

from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from prism.billing.plans import EVALUATION, PLANS, Plan
from prism.db.models import Subscription, UsageRecord, Workspace

PAYMENT_GRACE = timedelta(days=7)
# A renewal can reach PRISM late. The paid plan keeps working this long past its period.
RENEWAL_SLACK = timedelta(days=3)


@dataclass(frozen=True)
class Entitlement:
    plan: Plan
    limit: int
    used: int
    window_start: datetime
    window_end: datetime
    payment_overdue: bool  # the grace period is over

    @property
    def remaining(self) -> int:
        return 0 if self.payment_overdue else max(0, self.limit - self.used)


def add_months(start: datetime, months: int) -> datetime:
    """The same day some months later, or the last day of a shorter month."""
    index = start.month - 1 + months
    year, month = start.year + index // 12, index % 12 + 1
    day = min(start.day, calendar.monthrange(year, month)[1])
    return start.replace(year=year, month=month, day=day)


def month_window(anchor: datetime, now: datetime) -> tuple[datetime, datetime]:
    """The month containing ``now``, counted from ``anchor``."""
    months = (now.year - anchor.year) * 12 + now.month - anchor.month
    if add_months(anchor, months) > now:
        months -= 1
    return add_months(anchor, months), add_months(anchor, months + 1)


def paid_plan(subscription: Subscription | None, now: datetime) -> Plan | None:
    """The plan this subscription gives right now, or None."""
    if subscription is None or subscription.status not in ("ACTIVE", "PAST_DUE"):
        return None
    # An agreement the operator recorded ends on its date; nothing renews it by itself.
    slack = timedelta(0) if subscription.provider == "manual" else RENEWAL_SLACK
    if subscription.status == "ACTIVE" and now >= subscription.period_end + slack:
        return None
    return PLANS.get(subscription.plan)


def entitlement(db: Session, workspace: Workspace, now: datetime) -> Entitlement:
    subscription = db.get(Subscription, workspace.id)
    plan = paid_plan(subscription, now)
    if plan is not None and subscription is not None:
        start, end = month_window(subscription.period_start.astimezone(UTC), now)
    else:
        first = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
        start, end = month_window(first, now)
    overdue = (
        plan is not None
        and subscription is not None
        and subscription.status == "PAST_DUE"
        and now - (subscription.past_due_since or now) > PAYMENT_GRACE
    )
    plan = plan or EVALUATION
    used = db.scalar(
        select(func.count())
        .select_from(UsageRecord)
        .where(
            UsageRecord.workspace_id == workspace.id,
            UsageRecord.at >= start,
            UsageRecord.credited_at.is_(None),
        )
    )
    override = workspace.monthly_review_limit
    return Entitlement(
        plan=plan,
        limit=plan.monthly_reviews if override is None else override,
        used=used or 0,
        window_start=start,
        window_end=end,
        payment_overdue=overdue,
    )


class LimitReachedError(Exception):
    """This workspace may not start another review now. ``allowed`` has the plan's numbers."""

    def __init__(
        self,
        code: Literal["review-limit", "payment-overdue", "plan-limit"],
        allowed: Entitlement | None = None,
    ) -> None:
        super().__init__(code)
        self.code = code
        self.allowed = allowed


def take_review(db: Session, workspace: Workspace, now: datetime) -> None:
    """Use one review of the daily safety limit and the plan, or raise ``LimitReachedError``.

    The one rule for reviews started by a person and by an event. The caller holds the lock on
    the workspace's row, so two at once cannot both take the last review.
    """
    today = now.astimezone(UTC).date()
    if workspace.usage_day != today:
        workspace.usage_day, workspace.usage_count = today, 0
    if workspace.usage_count >= workspace.daily_review_limit:
        raise LimitReachedError("review-limit")
    allowed = entitlement(db, workspace, now)
    if allowed.payment_overdue:
        raise LimitReachedError("payment-overdue", allowed)
    if allowed.remaining == 0:
        raise LimitReachedError("plan-limit", allowed)
    workspace.usage_count += 1


def count_review(db: Session, workspace_id: uuid.UUID, audit_id: uuid.UUID, now: datetime) -> None:
    db.add(UsageRecord(workspace_id=workspace_id, audit_id=audit_id, at=now))


def credit_review(db: Session, audit_id: uuid.UUID, now: datetime) -> None:
    """Give a review back, once. Does nothing for reviews that were never counted."""
    db.execute(
        update(UsageRecord)
        .where(UsageRecord.audit_id == audit_id, UsageRecord.credited_at.is_(None))
        .values(credited_at=now)
    )
