"""Plans, payment and billing history for one workspace.

Admins can look; only owners can spend. Every payment happens on the provider's own pages.
"""

from collections.abc import Callable
from typing import Annotated

from fastapi import APIRouter, Depends, Request
from sqlalchemy import select

from prism.api.audits import Viewer, ViewerDep
from prism.api.deps import CsrfAuthDep, GitHubHttpDep, SettingsDep
from prism.api.problems import ProblemError
from prism.api.schemas import (
    BillingOut,
    InvoiceOut,
    LinkOut,
    PlanChoice,
    PlanOut,
    SubscriptionOut,
)
from prism.api.sessions import record_audit, utcnow
from prism.api.workspaces import WorkspaceId, open_workspace, usage_out
from prism.billing.dodo import TEST_NAME
from prism.billing.plans import PAID_PLANS, is_upgrade
from prism.billing.provider import BillingError, BillingProvider
from prism.billing.service import (
    blocks_purchase,
    is_live,
    lock_workspace,
    provider_from_settings,
    sync,
)
from prism.billing.usage import entitlement
from prism.core.config import Settings
from prism.db.models import Invoice, Subscription

router = APIRouter(prefix="/api/workspaces/{workspace_id}/billing", tags=["billing"])


def get_billing(settings: SettingsDep, http: GitHubHttpDep) -> BillingProvider | None:
    return provider_from_settings(settings, http)


BillingDep = Annotated[BillingProvider | None, Depends(get_billing)]


def _price(settings: Settings, plan: str) -> str | None:
    return settings.billing_prices.get(plan)


def _billing_out(
    viewer: Viewer, workspace_id: WorkspaceId, provider: BillingProvider | None
) -> BillingOut:
    db = viewer.db
    workspace, _ = open_workspace(viewer, workspace_id, "ADMIN")
    subscription = db.get(Subscription, workspace_id, populate_existing=True)
    test_mode = provider is not None and provider.test_mode
    # A payment made in test mode never belongs in a history of real ones.
    hidden = () if test_mode else (Invoice.provider != TEST_NAME,)
    invoices = db.scalars(
        select(Invoice)
        .where(Invoice.workspace_id == workspace_id, *hidden)
        .order_by(Invoice.issued_at.desc())
        .limit(50)
    ).all()
    sold = provider.plans() if provider else ()
    current = None
    if subscription is not None:
        current = SubscriptionOut(
            plan=subscription.plan,
            next_plan=subscription.next_plan,
            status=subscription.status,  # type: ignore[arg-type]  # limited by a database check
            self_service=subscription.provider != "manual",
            period_start=subscription.period_start,
            period_end=subscription.period_end,
            cancel_at_period_end=subscription.cancel_at_period_end,
        )
    return BillingOut(
        online_payments=provider is not None,
        test_mode=test_mode,
        terms_url=viewer.settings.terms_url,
        refund_url=viewer.settings.refund_url,
        usage=usage_out(entitlement(db, workspace, utcnow())),
        plans=[
            PlanOut(
                id=p.id,
                name=p.name,
                monthly_reviews=p.monthly_reviews,
                summary=p.summary,
                price=_price(viewer.settings, p.id),
                can_buy=p.id in sold and _price(viewer.settings, p.id) is not None,
            )
            for p in PAID_PLANS
        ],
        subscription=current,
        invoices=[
            InvoiceOut(
                reference=i.reference,
                status=i.status,  # type: ignore[arg-type]  # limited by a database check
                amount_minor=i.amount_minor,
                currency=i.currency,
                issued_at=i.issued_at,
            )
            for i in invoices
        ],
    )


@router.get("", response_model=BillingOut)
def show_billing(workspace_id: WorkspaceId, viewer: ViewerDep, provider: BillingDep) -> BillingOut:
    return _billing_out(viewer, workspace_id, provider)


def _need(provider: BillingProvider | None) -> BillingProvider:
    if provider is None:
        raise ProblemError(
            503, "billing-not-configured", "Online payment is not set up on this server"
        )
    return provider


def _ask[T](call: Callable[[], T]) -> T:
    try:
        return call()
    except BillingError as exc:
        raise ProblemError(
            503 if exc.temporary else 502,
            "billing-provider",
            "The payment provider did not confirm this",
            detail="Reload this page in a minute to see whether it went through.",
        ) from None


def _sellable(viewer: Viewer, provider: BillingProvider, plan: str) -> None:
    if plan not in provider.plans() or _price(viewer.settings, plan) is None:
        raise ProblemError(422, "unknown-plan", "This plan cannot be bought here")


def _my_subscription(
    viewer: Viewer, workspace_id: WorkspaceId, provider: BillingProvider | None
) -> tuple[Subscription, str, BillingProvider]:
    """The live online subscription of a workspace this person owns."""
    open_workspace(viewer, workspace_id, "OWNER")
    subscription = viewer.db.get(Subscription, workspace_id, populate_existing=True)
    reference = subscription.provider_subscription_id if subscription else None
    if (
        subscription is None
        or reference is None
        or not is_live(subscription)
        or (provider is not None and subscription.provider != provider.name)
    ):
        raise ProblemError(409, "no-subscription", "There is no online subscription to change")
    return subscription, reference, _need(provider)


def _return_url(viewer: Viewer) -> str:
    return f"{viewer.settings.ui_base_url.rstrip('/')}/?view=billing"


def _log(
    viewer: Viewer, request: Request, action: str, workspace_id: WorkspaceId, **details: str
) -> None:
    record_audit(
        viewer.db,
        action,
        "success",
        actor_user_id=viewer.user_id,
        client_ip=request.client.host if request.client else None,
        details=details,
        workspace_id=workspace_id,
    )
    viewer.db.commit()


@router.post("/checkout", response_model=LinkOut)
def start_checkout(
    workspace_id: WorkspaceId,
    body: PlanChoice,
    request: Request,
    auth: CsrfAuthDep,
    viewer: ViewerDep,
    provider: BillingDep,
) -> LinkOut:
    """A link to the provider's payment page. The plan starts once the provider confirms it."""
    workspace, _ = open_workspace(viewer, workspace_id, "OWNER")
    billing = _need(provider)
    _sellable(viewer, billing, body.plan)
    if workspace.status != "ACTIVE":
        # Never take money for an account that cannot start reviews.
        raise ProblemError(403, "workspace-not-active", "This account is not active yet")
    lock_workspace(viewer.db, workspace_id)
    current = viewer.db.get(Subscription, workspace_id, populate_existing=True)
    if blocks_purchase(current, billing, utcnow()):
        raise ProblemError(409, "already-subscribed", "This workspace already has a subscription")
    url = _ask(lambda: billing.checkout_url(workspace_id, body.plan, _return_url(viewer)))
    _log(viewer, request, "billing.checkout", workspace_id, plan=body.plan)
    return LinkOut(url=url)


@router.post("/plan", response_model=BillingOut)
def change_plan(
    workspace_id: WorkspaceId,
    body: PlanChoice,
    request: Request,
    auth: CsrfAuthDep,
    viewer: ViewerDep,
    provider: BillingDep,
) -> BillingOut:
    """A bigger plan starts at once and is charged for the rest of the period. A smaller one
    starts at the next renewal; choosing the current plan again takes that back."""
    subscription, reference, billing = _my_subscription(viewer, workspace_id, provider)
    _sellable(viewer, billing, body.plan)
    if subscription.plan != body.plan:
        bigger = is_upgrade(subscription.plan, body.plan)
        _ask(lambda: billing.change_plan(reference, body.plan, now=bigger))
    elif subscription.next_plan is not None:
        _ask(lambda: billing.keep_plan(reference))
    else:
        raise ProblemError(409, "same-plan", "This is already the current plan")
    _log(viewer, request, "billing.plan", workspace_id, plan=body.plan)
    _ask(lambda: sync(viewer.db, billing, reference, utcnow()))
    viewer.db.commit()
    return _billing_out(viewer, workspace_id, provider)


@router.post("/cancel", response_model=BillingOut)
def cancel(
    workspace_id: WorkspaceId,
    request: Request,
    auth: CsrfAuthDep,
    viewer: ViewerDep,
    provider: BillingDep,
) -> BillingOut:
    """Stop at the end of the paid period. Nothing is deleted."""
    return _set_cancel(workspace_id, request, viewer, provider, stop=True)


@router.post("/resume", response_model=BillingOut)
def resume(
    workspace_id: WorkspaceId,
    request: Request,
    auth: CsrfAuthDep,
    viewer: ViewerDep,
    provider: BillingDep,
) -> BillingOut:
    """Take back a cancellation that has not happened yet."""
    return _set_cancel(workspace_id, request, viewer, provider, stop=False)


def _set_cancel(
    workspace_id: WorkspaceId,
    request: Request,
    viewer: Viewer,
    provider: BillingProvider | None,
    *,
    stop: bool,
) -> BillingOut:
    _, reference, billing = _my_subscription(viewer, workspace_id, provider)
    _ask(lambda: billing.set_cancel(reference, cancel=stop))
    _log(viewer, request, "billing.cancel" if stop else "billing.resume", workspace_id)
    _ask(lambda: sync(viewer.db, billing, reference, utcnow()))
    viewer.db.commit()
    return _billing_out(viewer, workspace_id, provider)


@router.post("/portal", response_model=LinkOut)
def open_portal(
    workspace_id: WorkspaceId, auth: CsrfAuthDep, viewer: ViewerDep, provider: BillingDep
) -> LinkOut:
    """The provider's page for changing the card and downloading tax invoices."""
    open_workspace(viewer, workspace_id, "OWNER")
    billing = _need(provider)
    subscription = viewer.db.get(Subscription, workspace_id)
    known = subscription is not None and subscription.provider == billing.name
    customer = subscription.provider_customer_id if subscription and known else None
    if customer is None:
        raise ProblemError(409, "no-subscription", "There is nothing to manage yet")
    return LinkOut(url=_ask(lambda: billing.portal_url(customer, _return_url(viewer))))
