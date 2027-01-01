"""Keeping PRISM's copy of subscriptions equal to the payment provider's.

``sync`` is the only way a provider's state gets in. It locks the workspace first and asks the
provider second, so two webhooks at once, a repeat, or an old one can never leave older state
behind. The hourly ``reconcile`` runs the same function, so a lost webhook heals by itself, also
the one that would have told PRISM about a purchase in the first place.
"""

import logging
import uuid
from datetime import datetime, timedelta

import httpx
from sqlalchemy import select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from prism.billing.dodo import TEST_NAME, DodoBilling
from prism.billing.provider import BillingError, BillingProvider, SubscriptionState
from prism.core.config import Settings
from prism.db.models import AuditLogEntry, Invoice, Subscription, Workspace

log = logging.getLogger("prism.billing")

# Someone who left the payment page can start again after this long. Until then the first payment
# may still arrive, and a second one would be charged as well.
UNFINISHED_BLOCKS = timedelta(hours=1)
# How old a purchase may be for the hourly check to discover it. The provider gives up on a webhook
# after about a day, so this also covers a server that was down for weeks.
DISCOVERY_WINDOW = timedelta(days=35)
# The same duplicate is reported to the workspace once in this time, not every hour.
DUPLICATE_REPORTED_EVERY = timedelta(days=1)


def provider_from_settings(settings: Settings, http: httpx.Client) -> BillingProvider | None:
    """The configured provider, or None. ``Settings`` already refused unapproved live keys."""
    if (
        settings.billing_provider == "none"
        or settings.billing_api_key is None
        or settings.billing_webhook_secret is None
    ):
        return None
    return DodoBilling(
        http,
        api_key=settings.billing_api_key,
        webhook_secret=settings.billing_webhook_secret,
        products=settings.billing_products,
    )


def is_live(subscription: Subscription | None) -> bool:
    """Whether the provider may still charge for this subscription."""
    return (
        subscription is not None
        and subscription.provider != "manual"
        and subscription.status in ("PENDING", "ACTIVE", "PAST_DUE", "PAUSED")
    )


def is_leftover(subscription: Subscription, provider: BillingProvider) -> bool:
    """Bought in test mode, on a server that takes real payments now. Nobody paid for it."""
    return subscription.provider == TEST_NAME and not provider.test_mode


def blocks_purchase(
    subscription: Subscription | None, provider: BillingProvider, now: datetime
) -> bool:
    """Whether buying a plan now could charge this customer twice."""
    if subscription is None or not is_live(subscription) or is_leftover(subscription, provider):
        return False
    return subscription.status != "PENDING" or now - subscription.period_start < UNFINISHED_BLOCKS


def lock_workspace(db: Session, workspace_id: uuid.UUID) -> Workspace | None:
    return db.get(Workspace, workspace_id, with_for_update=True, populate_existing=True)


def sync(
    db: Session, provider: BillingProvider, subscription_id: str, now: datetime
) -> uuid.UUID | None:
    """Copy one subscription and its payments. Returns the workspace, or None if unknown."""
    workspace_id = db.scalar(
        select(Subscription.workspace_id).where(
            Subscription.provider == provider.name,
            Subscription.provider_subscription_id == subscription_id,
        )
    )
    if workspace_id is None:
        workspace_id = provider.fetch(subscription_id).workspace_id
    if workspace_id is None or lock_workspace(db, workspace_id) is None:
        log.warning("a subscription does not belong to any workspace; nothing was changed")
        return None
    state = provider.fetch(subscription_id)
    current = db.get(Subscription, workspace_id, populate_existing=True)
    mine = current is not None and current.provider == provider.name
    if current is None or (mine and current.provider_subscription_id == subscription_id):
        _store(db, provider, workspace_id, current, state, now)
    elif state.status in ("ENDED", "PENDING"):
        pass  # an old or unfinished one; the current one counts
    elif is_live(current) and current.status != "PENDING" and not is_leftover(current, provider):
        # Two paid subscriptions. Keep the first and make it visible: someone must refund.
        log.error("workspace %s has a second live subscription", workspace_id)
        if not _duplicate_reported(db, workspace_id, now):
            _log(db, "billing.duplicate_subscription", workspace_id, outcome="failure")
    else:
        _store(db, provider, workspace_id, current, state, now)
    # Whichever subscription counts, the history shows every payment that was made.
    for payment in provider.payments(subscription_id):
        values = {"status": payment.status}
        db.execute(
            pg_insert(Invoice)
            .values(
                id=uuid.uuid7(),
                workspace_id=workspace_id,
                provider=provider.name,
                reference=payment.reference,
                amount_minor=payment.amount_minor,
                currency=payment.currency,
                issued_at=payment.at,
                **values,
            )
            .on_conflict_do_update(index_elements=["provider", "reference"], set_=values)
        )
    db.flush()
    return workspace_id


def _store(
    db: Session,
    provider: BillingProvider,
    workspace_id: uuid.UUID,
    current: Subscription | None,
    state: SubscriptionState,
    now: datetime,
) -> None:
    before = (current.status, current.plan, current.cancel_at_period_end) if current else None
    past_due_since = None
    if state.status == "PAST_DUE":
        known = current.past_due_since if current and current.status == "PAST_DUE" else None
        past_due_since = known or now
    if current is None:
        current = Subscription(workspace_id=workspace_id)
        db.add(current)
    current.provider = provider.name
    current.provider_subscription_id = state.subscription_id
    current.provider_customer_id = state.customer_id
    current.plan = state.plan
    current.next_plan = state.next_plan
    current.status = state.status
    current.period_start = state.period_start
    current.period_end = state.period_end
    current.cancel_at_period_end = state.cancel_at_period_end
    current.past_due_since = past_due_since
    current.updated_at = now
    db.flush()
    if before != (state.status, state.plan, state.cancel_at_period_end):
        _log(db, "billing.update", workspace_id, plan=state.plan, status=state.status)


def _duplicate_reported(db: Session, workspace_id: uuid.UUID, now: datetime) -> bool:
    return (
        db.scalar(
            select(AuditLogEntry.id)
            .where(
                AuditLogEntry.workspace_id == workspace_id,
                AuditLogEntry.action == "billing.duplicate_subscription",
                AuditLogEntry.ts > now - DUPLICATE_REPORTED_EVERY,
            )
            .limit(1)
        )
        is not None
    )


def _log(
    db: Session, action: str, workspace_id: uuid.UUID, *, outcome: str = "success", **details: str
) -> None:
    db.add(
        AuditLogEntry(action=action, outcome=outcome, workspace_id=workspace_id, details=details)
    )


def reconcile(db: Session, provider: BillingProvider, now: datetime) -> int:
    """Ask again about every subscription that may still change, and look for purchases that PRISM
    never heard of. Commits one at a time. Returns how many of them belong to a workspace."""
    if not provider.test_mode:
        # The first run after test mode was switched off: what was bought there gives nothing now.
        db.execute(
            update(Subscription)
            .where(Subscription.provider == TEST_NAME, Subscription.status != "ENDED")
            .values(status="ENDED", updated_at=now)
        )
        db.commit()
    known = [
        str(found)
        for found in db.scalars(
            select(Subscription.provider_subscription_id).where(
                Subscription.provider == provider.name,
                Subscription.status != "ENDED",
                Subscription.provider_subscription_id.is_not(None),
            )
        )
    ]
    db.commit()  # nothing may stay open while the provider is asked
    try:
        running = provider.running_since(now - DISCOVERY_WINDOW)
    except BillingError as exc:
        log.warning("billing check did not look for unknown purchases: %s", exc)
        running = []
    checked = 0
    for subscription_id in dict.fromkeys([*known, *running]):
        try:
            workspace_id = sync(db, provider, subscription_id, now)
            db.commit()
            checked += workspace_id is not None
        except BillingError as exc:
            db.rollback()
            log.warning("billing check skipped: %s", exc)
    return checked
