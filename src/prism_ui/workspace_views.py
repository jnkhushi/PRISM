"""Team and billing pages.

The API decides who may do what; these pages hide what it would refuse anyway. GitHub logins
come from outside, so they are only ever shown as plain text or in a data table.
"""

from collections.abc import Callable
from datetime import datetime
from typing import Literal

import streamlit as st

from prism.api.schemas import (
    ActivityOut,
    BillingOut,
    InvoiceOut,
    MemberOut,
    MeResponse,
    PlanOut,
    SubscriptionOut,
    UsageOut,
    WorkspaceOut,
)
from prism_ui import components as ui
from prism_ui.api_client import ApiError, PrismApi
from prism_ui.settings import get_ui_settings

PolicyLabel = Literal["Terms", "Privacy policy", "Refund policy"]
CHOSEN = "prism_workspace"
FLASH = "prism_flash"
ROLES = {"OWNER": "Owner", "ADMIN": "Admin", "MEMBER": "Member"}
ROLE_RULES = (
    ("Member", "Read and start reviews in the repositories GitHub lets them read"),
    ("Admin", "Also remove members, set how long reviews are kept, see activity and billing"),
    ("Owner", "Also change roles, pay, cancel and delete the workspace"),
)
ACTIONS = {
    "audit.create": "Started a review",
    "audit.cancel": "Cancelled a review",
    "audit.delete": "Deleted a review",
    "repository.delete_reviews": "Deleted every review of a repository",
    "repository.automatic_reviews": "Changed automatic reviews",
    "member.role": "Changed a role",
    "member.remove": "Removed a member",
    "member.restore": "Let a member back in",
    "workspace.retention": "Changed how long reviews are kept",
    "workspace.activate": "Workspace activated",
    "workspace.suspend": "Workspace suspended",
    "github.uninstalled": "GitHub App uninstalled",
    "github.suspended": "GitHub App suspended",
    "billing.checkout": "Opened the payment page",
    "billing.plan": "Changed the plan",
    "billing.cancel": "Cancelled the subscription",
    "billing.resume": "Resumed the subscription",
    "billing.update": "Subscription updated",
    "billing.invoice": "Invoice recorded",
    "billing.duplicate_subscription": "Second subscription found: contact support",
}
STATES: dict[str, tuple[str, ui.Tone]] = {
    "PENDING": ("Waiting for payment", "warn"),
    "ACTIVE": ("Active", "ok"),
    "PAST_DUE": ("Payment failed", "danger"),
    "PAUSED": ("Paused", "warn"),
    "ENDED": ("Ended", "neutral"),
}
# Currencies without a smaller unit: 500 means 500, not 5.00.
WHOLE_CURRENCIES = frozenset({"JPY", "KRW", "VND", "CLP", "ISK", "XAF", "XOF", "UGX", "PYG"})


def day(value: datetime) -> str:
    return f"{value.day} {value:%B %Y}"


def flash(title: str, body: str, tone: ui.Tone = "ok") -> None:
    """Show a message after the page reloads with the new state."""
    st.session_state[FLASH] = (title, body, tone)
    st.rerun()


def show_flash() -> None:
    waiting = st.session_state.pop(FLASH, None)
    if waiting is not None:
        ui.notice(*waiting)


def refused(exc: ApiError) -> None:
    ui.notice(exc.title, exc.detail or "Nothing was changed.", "danger")


def pick_workspace(client: PrismApi, what: str) -> WorkspaceOut | None:
    """The workspace this page is about. Asks only when there is more than one."""
    if get_ui_settings().demo_mode:
        ui.empty_state(
            f"No {what} in the demo",
            "The demo has no accounts. On a PRISM server this page belongs to the GitHub "
            "account that installed the App.",
        )
        return None
    items = client.workspaces().items
    if not items:
        ui.empty_state(
            "No workspace yet",
            "A workspace appears when the PRISM GitHub App is installed on an account and you "
            "can read one of its repositories. Start under Repositories.",
        )
        return None
    if len(items) == 1:
        return items[0]
    ids = [w.id for w in items]
    names = {w.id: w.login for w in items}
    before = st.session_state.get(CHOSEN)
    index = ids.index(before) if before in ids else 0
    chosen = st.selectbox("Workspace", ids, index=index, format_func=lambda i: names[i])
    st.session_state[CHOSEN] = chosen
    return items[ids.index(chosen)]


def policy_links(*links: tuple[PolicyLabel, str | None]) -> None:
    """Links to the operator's published legal pages, for those that exist."""
    found = [(label, url) for label, url in links if url and url.startswith("https://")]
    if found:
        with st.container(horizontal=True):
            for label, url in found:
                st.link_button(label, url)


def usage_facts(usage: UsageOut) -> None:
    ui.facts(
        ("Plan", usage.plan_name),
        ("Reviews this month", f"{usage.used} of {usage.limit}"),
        ("Next month starts", day(usage.window_end)),
    )


# --- Team --------------------------------------------------------------------------------------


def team_view(client: PrismApi, me: MeResponse) -> None:
    ui.page_header("Team", "Who uses this workspace, and what they may manage.")
    show_flash()
    workspace = pick_workspace(client, "team")
    if workspace is None:
        return
    members = client.members(workspace.id).items
    active = [m for m in members if not m.removed]
    ui.section(
        "Members",
        "Teammates join by signing in with GitHub. Anyone who can read a connected repository "
        "can. GitHub decides which repositories each person sees; a role never adds one.",
    )
    st.dataframe(
        [
            {
                "GitHub login": m.login,
                "Role": ROLES[m.role],
                "Joined": day(m.joined_at),
                "Access": "Removed" if m.removed else "Active",
            }
            for m in members
        ],
        hide_index=True,
        width="stretch",
    )
    if workspace.my_role == "MEMBER":
        ui.section("What each role may do")
        ui.table(("Role", "May"), ROLE_RULES)
    else:
        with st.container(key="prism-split-team"):
            left, right = st.columns(2, gap="medium")
        with left, st.container(key="prism-panel-member"):
            _manage_member(client, me, workspace, members, active)
        with right, st.container(key="prism-panel-roles"):
            ui.section("What each role may do")
            ui.facts(*ROLE_RULES)
    if workspace.my_role != "MEMBER":
        _activity(client.activity(workspace.id).items)


def _manage_member(
    client: PrismApi,
    me: MeResponse,
    workspace: WorkspaceOut,
    members: list[MemberOut],
    active: list[MemberOut],
) -> None:
    owner = workspace.my_role == "OWNER"
    choices = [m for m in members if owner or (m.role == "MEMBER" and not m.is_me)]
    ui.section("Change a member")
    if owner and len(active) == 1 and len(members) == 1:
        st.caption("You are the only member so far.")
        return
    if not choices:
        st.caption("There is nobody here whose access you may change.")
        return
    names = {m.user_id: m.login for m in choices}
    chosen_id = st.selectbox("Member", list(names), format_func=lambda i: names[i])
    member = next(m for m in choices if m.user_id == chosen_id)
    if member.removed:
        st.caption("This person was removed. GitHub must still give them access to come back.")
        if st.button("Let back in"):
            _try(lambda: client.restore_member(workspace.id, member.user_id, me.csrf_token))
            flash("Let back in", "They can sign in again as a member.")
        return
    if owner:
        order = list(ROLES)
        role = st.selectbox(
            "Role",
            order,
            index=order.index(member.role),
            format_func=lambda r: ROLES[r],
            key=f"role-{member.user_id}",
        )
        if st.button("Save role", disabled=role == member.role):
            _try(lambda: client.set_role(workspace.id, member.user_id, role, me.csrf_token))
            flash("Role changed", f"The new role is {ROLES[role]}.")
    sure = st.checkbox(
        "Remove this person from PRISM. Their access on GitHub does not change",
        key=f"remove-{member.user_id}",
    )
    if st.button("Remove member", disabled=not sure):
        _try(lambda: client.remove_member(workspace.id, member.user_id, me.csrf_token))
        flash("Removed", "They can no longer see this workspace or its reviews in PRISM.")


def _try(action: Callable[[], None]) -> None:
    """Run an API call; on refusal say why and stop drawing the page."""
    try:
        action()
    except ApiError as exc:
        refused(exc)
        st.stop()


def _activity(items: list[ActivityOut]) -> None:
    ui.section("Activity", "The latest 100 changes and reviews in this workspace.")
    if not items:
        ui.empty_state("Nothing yet", "Reviews and changes will be listed here.")
        return
    st.dataframe(
        [
            {
                "When (UTC)": f"{a.at:%Y-%m-%d %H:%M}",
                "Who": a.actor or "PRISM",
                "What": ACTIONS.get(a.action, a.action),
                "Details": ", ".join(f"{k.replace('_', ' ')}: {v}" for k, v in a.details.items()),
            }
            for a in items
        ],
        hide_index=True,
        width="stretch",
    )


# --- Plan and billing --------------------------------------------------------------------------


def billing_view(client: PrismApi, me: MeResponse) -> None:
    ui.page_header("Plan and billing", "What this workspace may use and what it pays for.")
    show_flash()
    workspace = pick_workspace(client, "billing")
    if workspace is None:
        return
    if workspace.my_role == "MEMBER":
        usage_facts(workspace.usage)
        st.caption("Owners and admins see payments and invoices here.")
        return
    billing = client.billing(workspace.id)
    if billing.test_mode:
        ui.notice(
            "Test mode",
            "Payments on this server use the provider's test mode. No money moves.",
            "warn",
        )
    _usage(billing.usage)
    owner = workspace.my_role == "OWNER"
    current = billing.subscription
    if current is not None:
        with st.container(key="prism-panel-subscription"):
            _subscription(client, me, workspace, current, owner)
    online = current is not None and current.self_service and current.status != "ENDED"
    _plans(client, me, workspace, billing, owner=owner, online=online)
    _invoices(billing.invoices)


def _usage(usage: UsageOut) -> None:
    ui.metrics(
        ui.Metric("Reviews left", usage.remaining, hint=f"of {usage.limit} this month"),
        ui.Metric("Reviews used", usage.used, hint="Failed reviews are not counted"),
        ui.Metric("Plan", usage.plan_name, hint=f"Next month starts {day(usage.window_end)}"),
    )
    ui.meter(usage.used, usage.limit, "reviews used this month")
    if usage.payment_overdue:
        ui.notice(
            "New reviews are paused",
            "The last payment failed more than a week ago. Reviews start again once it goes "
            "through. Everything already reviewed stays available.",
            "danger",
        )


def _subscription(
    client: PrismApi,
    me: MeResponse,
    workspace: WorkspaceOut,
    current: SubscriptionOut,
    owner: bool,
) -> None:
    ui.section("Subscription")
    ui.badges(STATES[current.status])
    until = "Ends on" if current.cancel_at_period_end else "Renews on"
    rows: list[tuple[str, object]] = [("Plan", current.plan.capitalize())]
    if current.status != "ENDED":
        rows.append((until, day(current.period_end)))
    if current.next_plan:
        rows.append(("Changes at renewal to", current.next_plan.capitalize()))
    ui.facts(*rows)
    if not current.self_service:
        st.caption("Agreed with the PRISM operator and paid by invoice. Nothing renews by itself.")
        return
    if not owner or current.status == "ENDED":
        return
    if st.button("Payment method and tax invoices"):
        _link_to(lambda: client.billing_link(workspace.id, "portal", me.csrf_token))
    if current.cancel_at_period_end:
        if st.button("Keep the subscription"):
            _try(lambda: client.billing_action(workspace.id, "resume", me.csrf_token))
            flash("Subscription kept", "It renews as before.")
        return
    sure = st.checkbox("Cancel at the end of the paid period. No reviews are deleted")
    if st.button("Cancel subscription", disabled=not sure):
        _try(lambda: client.billing_action(workspace.id, "cancel", me.csrf_token))
        flash("Cancelled", "The plan stays active until the end of the paid period.")


def _link_to(get: Callable[[], str]) -> None:
    """Show the payment provider's link. Streamlit cannot redirect, so it takes one more click."""
    try:
        url = get()
    except ApiError as exc:
        refused(exc)
        return
    if url.startswith("https://"):
        st.link_button("Continue on the payment page", url, type="primary")


def _plans(
    client: PrismApi,
    me: MeResponse,
    workspace: WorkspaceOut,
    billing: BillingOut,
    *,
    owner: bool,
    online: bool,
) -> None:
    ui.section("Plans", "One price for the whole workspace. Everyone on the team is included.")
    if not any(p.can_buy for p in billing.plans):
        ui.notice(
            "Online payment is not available yet",
            "Plans are agreed directly with the PRISM operator. See Help for how to get in touch.",
            "info",
        )
    with st.container(key="prism-split-plans"):
        columns = st.columns(len(billing.plans), gap="medium")
    for column, plan in zip(columns, billing.plans, strict=True):
        with column, st.container(key=f"prism-panel-plan-{plan.id}"):
            with st.container(key=f"prism-title-plan-{plan.id}"):
                st.text(plan.name)
            st.caption(f"{plan.monthly_reviews} reviews a month")
            with st.container(key=f"prism-price-{plan.id}"):
                st.text(plan.price or "Price not set yet")
            st.text(plan.summary)
            if owner and plan.can_buy and workspace.status == "ACTIVE":
                _choose(client, me, workspace, billing.subscription, plan, online=online)
    if billing.online_payments:
        st.caption(
            "After paying, the plan appears here within a few minutes. Reload the page to check. "
            "A larger plan starts at once; a smaller one starts at the next renewal."
        )
        policy_links(("Terms", billing.terms_url), ("Refund policy", billing.refund_url))


def _choose(
    client: PrismApi,
    me: MeResponse,
    workspace: WorkspaceOut,
    current: SubscriptionOut | None,
    plan: PlanOut,
    *,
    online: bool,
) -> None:
    if not online or current is None:
        if st.button(f"Choose {plan.name}", key=f"buy-{plan.id}"):
            _link_to(
                lambda: client.billing_link(workspace.id, "checkout", me.csrf_token, plan=plan.id)
            )
        return
    if current.plan == plan.id and current.next_plan is None:
        st.caption("Current plan")
        return
    label = f"Stay on {plan.name}" if current.plan == plan.id else f"Switch to {plan.name}"
    sure = st.checkbox("Yes, change the plan", key=f"sure-{plan.id}")
    if st.button(label, key=f"switch-{plan.id}", disabled=not sure):
        _try(lambda: client.billing_action(workspace.id, "plan", me.csrf_token, plan=plan.id))
        flash("Plan changed", "The details below show what applies now and at renewal.")


def money(amount_minor: int, currency: str) -> str:
    if currency in WHOLE_CURRENCIES:
        return f"{amount_minor:,} {currency}"
    return f"{amount_minor / 100:,.2f} {currency}"


def _invoices(invoices: list[InvoiceOut]) -> None:
    ui.section("Billing history")
    if not invoices:
        ui.empty_state("No payments yet", "Payments and invoices will be listed here.")
        return
    states = {
        "PAID": "Paid",
        "FAILED": "Failed",
        "DUE": "To be paid",
        "REFUNDED": "Refunded",
        "PARTIAL": "Partly refunded",
    }
    st.dataframe(
        [
            {
                "Date": f"{i.issued_at:%Y-%m-%d}",
                "Amount": money(i.amount_minor, i.currency),
                "State": states[i.status],
                "Reference": i.reference,
            }
            for i in invoices
        ],
        hide_index=True,
        width="stretch",
    )
