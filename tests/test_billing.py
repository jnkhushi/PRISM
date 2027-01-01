"""Plans, usage limits and the payment provider adapter.

``FakeDodo`` plays the provider, with the field names from its published API description. These
tests prove PRISM's rules and how it reads that description. They cannot prove that the real
service behaves as described: see docs/BILLING.md.
"""

import json
import time
import uuid
from collections.abc import Callable
from datetime import UTC, date, datetime, timedelta
from typing import Any
from unittest.mock import MagicMock

import httpx
import pytest
from pydantic import SecretStr, ValidationError
from sqlalchemy import select, update
from sqlalchemy.orm import Session
from test_github_reviews import (  # noqa: F401  (fixtures)
    ALICE,
    BOB,
    REPO,
    Team,
    auth_settings,
    factory,
    key_file,
    team,
    work,
)
from test_workspaces import acme, user_id, workspace_id  # noqa: F401

from prism.admin import AdminError, _parser, run
from prism.api.billing import get_billing
from prism.api.sessions import utcnow
from prism.billing import service
from prism.billing.dodo import DodoBilling, sign
from prism.billing.plans import read_price
from prism.billing.provider import BadSignatureError, BillingError
from prism.billing.service import reconcile, sync
from prism.billing.usage import add_months, month_window
from prism.core.config import Settings
from prism.db.models import (
    AuditLogEntry,
    Invoice,
    Subscription,
    UsageRecord,
    WebhookDelivery,
    Workspace,
)

KEY = SecretStr("dodo_test_" + "k" * 12)
WEBHOOK_SECRET = SecretStr("whsec_" + "c2lnbmluZy1rZXktZm9yLXRlc3Rz")  # "signing-key-for-tests"
PRODUCTS = {"team": "pdt_team", "growth": "pdt_growth"}


class FakeDodo:
    def __init__(self) -> None:
        self.subscriptions: dict[str, dict[str, Any]] = {}
        self.payments: dict[str, list[dict[str, Any]]] = {}
        self.requests: list[httpx.Request] = []
        self.down = False
        self.metadata_on_subscription = True
        self.page_sizes: list[int] = []

    def subscribe(
        self, workspace: str, plan: str = "team", sub_id: str = "sub_1", **extra: Any
    ) -> None:
        now = datetime.now(UTC)
        metadata = {"workspace_id": workspace}
        self.subscriptions[sub_id] = {
            "subscription_id": sub_id,
            "status": "active",
            "product_id": PRODUCTS[plan],
            "customer": {"customer_id": "cus_1", "email": "not-stored@example.com"},
            "previous_billing_date": (now - timedelta(days=1)).isoformat(),
            "next_billing_date": (now + timedelta(days=29)).isoformat(),
            "created_at": now.isoformat(),
            "cancel_at_next_billing_date": False,
            "scheduled_change": None,
            "metadata": metadata if self.metadata_on_subscription else {},
            **extra,
        }
        self.payments.setdefault(sub_id, []).append(
            {
                "payment_id": f"pay_{sub_id}",
                "status": "succeeded",
                "total_amount": 1234,
                "currency": "USD",
                "created_at": now.isoformat(),
                "metadata": metadata,
            }
        )

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        assert request.url.host == "test.dodopayments.com"
        assert request.headers["Authorization"] == f"Bearer {KEY.get_secret_value()}"
        if self.down:
            return httpx.Response(503)
        path, method = request.url.path, request.method
        if path.startswith("/payments/"):
            owner = {p["payment_id"]: s for s, all_ in self.payments.items() for p in all_}
            found = owner.get(path.removeprefix("/payments/"))
            return httpx.Response(200 if found else 404, json={"subscription_id": found})
        body = json.loads(request.content) if request.content else {}
        if path == "/checkouts":
            url = "https://test.checkout.dodopayments.com/session/cks_1"
            return httpx.Response(200, json={"session_id": "cks_1", "checkout_url": url})
        if path == "/customers/cus_1/customer-portal/session":
            return httpx.Response(200, json={"link": "https://test.customer.dodopayments.com/x"})
        if path == "/payments":
            items = self.payments.get(request.url.params["subscription_id"], [])
            return httpx.Response(200, json={"items": items})
        if path == "/subscriptions":
            asked = request.url.params
            since = datetime.fromisoformat(asked["created_at_gte"])
            size, page = int(asked["page_size"]), int(asked["page_number"])
            assert size <= 100
            new = [
                s
                for s in self.subscriptions.values()
                if datetime.fromisoformat(s["created_at"]) >= since
            ]
            shown = new[page * size : (page + 1) * size]
            self.page_sizes.append(len(shown))
            return httpx.Response(200, json={"items": shown})
        parts = path.strip("/").split("/")
        sub = self.subscriptions.get(parts[1]) if parts[0] == "subscriptions" else None
        if sub is None:
            return httpx.Response(404)
        if method == "PATCH":
            sub |= body
        elif method == "DELETE":
            sub["scheduled_change"] = None
        elif method == "POST":
            if body["effective_at"] == "immediately":
                sub["product_id"] = body["product_id"]
            else:
                sub["scheduled_change"] = {"product_id": body["product_id"]}
            return httpx.Response(200, json={})
        return httpx.Response(200, json=sub)


@pytest.fixture
def dodo() -> FakeDodo:
    return FakeDodo()


@pytest.fixture
def provider(dodo: FakeDodo) -> DodoBilling:
    return DodoBilling(
        httpx.Client(transport=httpx.MockTransport(dodo.handler)),
        api_key=KEY,
        webhook_secret=WEBHOOK_SECRET,
        products=PRODUCTS,
    )


@pytest.fixture
def shop(acme: Team, provider: DodoBilling) -> Team:  # noqa: F811
    """Alice, an owner, on a server with online payment in test mode."""
    app: Any = acme.client.app
    app.dependency_overrides[get_billing] = lambda: provider
    app.state.settings = acme.settings.model_copy(
        update={"billing_price_team": "USD 1 per month", "billing_price_growth": "USD 2 per month"}
    )
    acme.back_to("alice")
    return acme


def billing(team: Team, path: str = "", method: str = "GET", **kwargs: Any) -> Any:  # noqa: F811
    return team.call(method, f"/api/workspaces/{workspace_id(team)}/billing{path}", **kwargs)


def notify(
    team: Team,  # noqa: F811
    sub_id: str | None = "sub_1",
    kind: str = "subscription.active",
    delivery: str = "evt_1",
    **data: str,
) -> int:
    named = {"subscription_id": sub_id} if sub_id else {}
    body = json.dumps({"type": kind, "data": named | data}).encode()
    stamp = str(int(time.time()))
    response = team.client.post(
        "/api/webhooks/billing",
        content=body,
        headers={
            "webhook-id": delivery,
            "webhook-timestamp": stamp,
            "webhook-signature": f"v1,AAAA {sign(WEBHOOK_SECRET, delivery, stamp, body)}",
        },
    )
    team.db.expire_all()
    return response.status_code


def subscription(team: Team) -> Subscription | None:  # noqa: F811
    team.db.expire_all()
    return team.db.get(Subscription, uuid.UUID(workspace_id(team)))


# --- Months --------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("anchor", "now", "start", "end"),
    [
        ("2026-12-15", "2026-12-15", "2026-12-15", "2027-01-15"),
        ("2026-12-15", "2027-03-14", "2027-02-15", "2027-03-15"),
        ("2026-01-31", "2026-02-28", "2026-02-28", "2026-03-31"),
        ("2026-01-31", "2026-03-30", "2026-02-28", "2026-03-31"),
        ("2027-06-10", "2027-06-01", "2027-05-10", "2027-06-10"),
    ],
)
def test_months_run_from_the_day_the_plan_started(
    anchor: str, now: str, start: str, end: str
) -> None:
    def at(day: str) -> datetime:
        return datetime.fromisoformat(day).replace(tzinfo=UTC)

    assert month_window(at(anchor), at(now)) == (at(start), at(end))
    assert add_months(at("2028-01-31"), 1) == at("2028-02-29")


# --- Limits --------------------------------------------------------------------------------------


def test_reviews_stop_at_the_monthly_limit_and_reading_goes_on(
    acme: Team,  # noqa: F811
    work: Callable[..., int],  # noqa: F811
) -> None:
    acme.db.execute(update(Workspace).values(monthly_review_limit=1))
    audit = acme.start().json()["id"]
    assert acme.start().status_code == 200  # the same review, not a second one
    work()
    refused = acme.start()
    assert refused.status_code == 402 and refused.json()["type"].endswith("/plan-limit")
    assert acme.client.get(f"/api/audits/{audit}/report.md").status_code == 200
    (ws,) = acme.client.get("/api/workspaces").json()["items"]
    assert (ws["usage"]["used"], ws["usage"]["remaining"]) == (1, 0)
    # Deleting the review does not buy another one. A new month does.
    acme.call("DELETE", f"/api/audits/{audit}")
    assert acme.start().status_code == 402
    acme.db.execute(update(UsageRecord).values(at=UsageRecord.at - timedelta(days=32)))
    assert acme.start().status_code == 202


def test_failed_and_unstarted_reviews_are_given_back(
    acme: Team,  # noqa: F811
    work: Callable[..., int],  # noqa: F811
) -> None:
    def used() -> int:
        acme.db.expire_all()
        (ws,) = acme.client.get("/api/workspaces").json()["items"]
        return int(ws["usage"]["used"])

    waiting = acme.start().json()["id"]
    assert used() == 1
    acme.call("POST", f"/api/audits/{waiting}/cancel")
    assert used() == 0
    acme.start()
    acme.github.overrides[f"/repos/{REPO}/pulls/7"] = httpx.Response(404)
    work()
    assert used() == 0
    del acme.github.overrides[f"/repos/{REPO}/pulls/7"]
    acme.start()
    work()
    assert used() == 1


def test_one_customers_use_does_not_count_for_another(acme: Team) -> None:  # noqa: F811
    other = Workspace(github_account_id=5, login="other", status="ACTIVE")
    acme.db.add(other)
    acme.db.flush()
    acme.db.add_all(UsageRecord(workspace_id=other.id, at=utcnow()) for _ in range(50))
    acme.db.commit()
    assert acme.start().status_code == 202


@pytest.mark.parametrize(
    ("status", "period_days", "overdue_days", "plan", "answer"),
    [
        ("ACTIVE", 10, None, "team", 202),
        ("ACTIVE", -2, None, "team", 202),  # the renewal is late
        ("ACTIVE", -4, None, "evaluation", 402),
        ("PAST_DUE", 10, 6, "team", 202),
        ("PAST_DUE", 10, 8, "team", 402),
        ("PAUSED", 10, None, "evaluation", 402),
        ("ENDED", 10, None, "evaluation", 402),
        ("PENDING", 10, None, "evaluation", 402),
    ],
)
def test_what_each_subscription_state_allows(
    acme: Team,  # noqa: F811
    status: str,
    period_days: int,
    overdue_days: int | None,
    plan: str,
    answer: int,
) -> None:
    """11 reviews are used: more than the evaluation allows, fewer than the team plan."""
    now = utcnow()
    ws = uuid.UUID(workspace_id(acme))
    acme.db.add(
        Subscription(
            workspace_id=ws,
            provider="dodo",
            provider_subscription_id="sub_1",
            plan="team",
            status=status,
            period_start=now - timedelta(days=15),
            period_end=now + timedelta(days=period_days),
            past_due_since=now - timedelta(days=overdue_days) if overdue_days else None,
            updated_at=now,
        )
    )
    acme.db.add_all(UsageRecord(workspace_id=ws, at=now) for _ in range(11))
    acme.db.commit()
    (found,) = acme.client.get("/api/workspaces").json()["items"]
    assert found["usage"]["plan"] == plan
    assert acme.start().status_code == answer


# --- Buying, changing, cancelling ----------------------------------------------------------------


def test_customer_buys_upgrades_downgrades_and_cancels(shop: Team, dodo: FakeDodo) -> None:
    ws = workspace_id(shop)
    page = billing(shop).json()
    assert (page["online_payments"], page["test_mode"], page["subscription"]) == (True, True, None)

    link = billing(shop, "/checkout", "POST", json={"plan": "team"}).json()["url"]
    assert link.startswith("https://test.checkout.dodopayments.com/")
    sent = json.loads(dodo.requests[-1].content)
    assert sent["metadata"] == {"workspace_id": ws}
    assert billing(shop).json()["subscription"] is None  # nothing until the provider confirms

    dodo.subscribe(ws)
    assert notify(shop) == 204
    page = billing(shop).json()
    assert (page["subscription"]["plan"], page["usage"]["limit"]) == ("team", 100)
    assert [(i["amount_minor"], i["status"]) for i in page["invoices"]] == [(1234, "PAID")]
    assert billing(shop, "/checkout", "POST", json={"plan": "team"}).status_code == 409

    up = billing(shop, "/plan", "POST", json={"plan": "growth"}).json()
    assert (up["subscription"]["plan"], up["usage"]["limit"]) == ("growth", 400)
    down = billing(shop, "/plan", "POST", json={"plan": "team"}).json()["subscription"]
    assert (down["plan"], down["next_plan"]) == ("growth", "team")  # keeps what was paid for
    kept = billing(shop, "/plan", "POST", json={"plan": "growth"}).json()["subscription"]
    assert kept["next_plan"] is None
    assert billing(shop, "/plan", "POST", json={"plan": "growth"}).status_code == 409

    assert billing(shop, "/cancel", "POST").json()["subscription"]["cancel_at_period_end"] is True
    assert billing(shop, "/resume", "POST").json()["subscription"]["cancel_at_period_end"] is False
    portal = billing(shop, "/portal", "POST").json()["url"]
    assert portal.startswith("https://test.customer.dodopayments.com/")

    dodo.subscriptions["sub_1"]["status"] = "cancelled"
    assert notify(shop, kind="subscription.cancelled", delivery="evt_2") == 204
    assert billing(shop).json()["usage"]["plan"] == "evaluation"
    assert billing(shop, "/cancel", "POST").status_code == 409
    log = shop.db.scalars(select(AuditLogEntry.action).where(AuditLogEntry.action.like("bill%")))
    assert set(log) >= {"billing.checkout", "billing.plan", "billing.cancel", "billing.update"}


def test_admins_look_but_only_owners_spend(shop: Team, dodo: FakeDodo) -> None:
    dodo.subscribe(workspace_id(shop))
    notify(shop)
    path = f"/api/workspaces/{workspace_id(shop)}/members/{user_id(shop, 'bob')}"
    shop.call("PATCH", path, json={"role": "ADMIN"})
    shop.back_to("bob")
    assert billing(shop).status_code == 200
    for action in ("/checkout", "/plan", "/cancel", "/resume", "/portal"):
        answer = billing(shop, action, "POST", json={"plan": "growth"})
        assert answer.status_code == 403, action


@pytest.mark.parametrize("plan", ["evaluation", "enterprise", ""])
def test_unknown_plans_cannot_be_bought(shop: Team, plan: str) -> None:
    assert billing(shop, "/checkout", "POST", json={"plan": plan}).status_code == 422


def test_a_plan_without_a_price_cannot_be_bought(shop: Team) -> None:
    app: Any = shop.client.app
    app.state.settings = shop.settings
    assert not any(p["can_buy"] for p in billing(shop).json()["plans"])
    assert billing(shop, "/checkout", "POST", json={"plan": "team"}).status_code == 422


def test_money_is_not_taken_from_an_account_that_cannot_review(shop: Team) -> None:
    shop.db.execute(update(Workspace).values(status="PENDING"))
    assert billing(shop, "/checkout", "POST", json={"plan": "team"}).status_code == 403


def test_without_a_provider_the_page_says_so(acme: Team) -> None:  # noqa: F811
    acme.back_to("alice")
    page = billing(acme).json()
    assert page["online_payments"] is False and not any(p["can_buy"] for p in page["plans"])
    assert billing(acme, "/checkout", "POST", json={"plan": "team"}).status_code == 503


def test_spending_needs_the_csrf_token(shop: Team) -> None:
    path = f"/api/workspaces/{workspace_id(shop)}/billing/checkout"
    assert shop.client.post(path, json={"plan": "team"}).status_code == 403


# --- Payment failures, webhooks, reconciliation --------------------------------------------------


def test_failed_payment_gives_a_week_then_recovers(shop: Team, dodo: FakeDodo) -> None:
    dodo.subscribe(workspace_id(shop), status="on_hold")
    dodo.payments["sub_1"][0]["status"] = "failed"
    notify(shop, kind="subscription.on_hold")
    page = billing(shop).json()
    assert (page["subscription"]["status"], page["invoices"][0]["status"]) == ("PAST_DUE", "FAILED")
    assert page["usage"]["payment_overdue"] is False
    first = subscription(shop)
    assert first is not None and first.past_due_since is not None
    shop.db.execute(update(Subscription).values(past_due_since=utcnow() - timedelta(days=8)))
    notify(shop, kind="payment.failed", delivery="evt_2")  # must not restart the week
    assert billing(shop).json()["usage"]["payment_overdue"] is True
    refused = shop.start()
    assert refused.status_code == 402 and refused.json()["type"].endswith("/payment-overdue")

    dodo.subscriptions["sub_1"]["status"] = "active"
    dodo.payments["sub_1"][0]["status"] = "succeeded"
    notify(shop, kind="payment.succeeded", delivery="evt_3")
    page = billing(shop).json()
    assert (page["subscription"]["status"], page["invoices"][0]["status"]) == ("ACTIVE", "PAID")
    assert len(page["invoices"]) == 1
    assert shop.start().status_code == 202


def test_repeated_and_late_webhooks_leave_the_current_state(shop: Team, dodo: FakeDodo) -> None:
    dodo.subscribe(workspace_id(shop))
    assert notify(shop) == 204
    asked = len(dodo.requests)
    assert notify(shop) == 204
    assert len(dodo.requests) == asked  # a repeat does nothing
    dodo.subscriptions["sub_1"]["status"] = "cancelled"
    notify(shop, kind="subscription.cancelled", delivery="evt_2")
    notify(shop, kind="subscription.active", delivery="evt_0")  # arrives last, says "active"
    found = subscription(shop)
    assert found is not None and found.status == "ENDED"


def test_provider_outage_makes_it_send_the_webhook_again(shop: Team, dodo: FakeDodo) -> None:
    dodo.subscribe(workspace_id(shop))
    dodo.down = True
    assert notify(shop) == 503
    assert subscription(shop) is None and shop.db.scalars(select(WebhookDelivery)).all() == []
    dodo.down = False
    assert notify(shop) == 204
    assert subscription(shop) is not None


def test_forged_old_or_altered_payment_webhooks_are_refused(provider: DodoBilling) -> None:
    body = b'{"type": "subscription.active", "data": {"subscription_id": "sub_1"}}'
    now = str(int(time.time()))
    old = str(int(time.time()) - 301)

    def headers(stamp: str = now, signature: str | None = None) -> dict[str, str]:
        good = sign(WEBHOOK_SECRET, "evt_1", stamp, body)
        return {
            "webhook-id": "evt_1",
            "webhook-timestamp": stamp,
            "webhook-signature": signature if signature is not None else good,
        }

    assert provider.read_webhook(headers(), body).subscription_id == "sub_1"
    other = sign(SecretStr("whsec_" + "b3RoZXItc2lnbmluZy1rZXktMTIz"), "evt_1", now, body)
    for bad in (headers(old), headers(signature=""), headers(signature=other), {}):
        with pytest.raises(BadSignatureError):
            provider.read_webhook(bad, body)
    with pytest.raises(BadSignatureError):
        provider.read_webhook(headers(), body.replace(b"sub_1", b"sub_2"))
    with pytest.raises(BadSignatureError):  # a missing key must not mean "anyone can sign"
        sign(SecretStr("whsec_"), "evt_1", now, body)


def test_subscription_for_an_unknown_workspace_changes_nothing(shop: Team, dodo: FakeDodo) -> None:
    dodo.subscribe(str(uuid.uuid4()))
    dodo.subscribe("not-a-uuid", sub_id="sub_2")
    assert notify(shop) == 204
    assert notify(shop, "sub_2", delivery="evt_2") == 204
    assert shop.db.scalars(select(Subscription)).all() == []
    assert shop.db.scalars(select(Invoice)).all() == []


def test_workspace_is_found_through_the_payment_too(shop: Team, dodo: FakeDodo) -> None:
    dodo.metadata_on_subscription = False
    dodo.subscribe(workspace_id(shop))
    notify(shop)
    assert subscription(shop) is not None


def test_a_second_subscription_is_reported_not_swallowed(shop: Team, dodo: FakeDodo) -> None:
    ws = workspace_id(shop)
    dodo.subscribe(ws)
    notify(shop)
    dodo.subscribe(ws, "growth", "sub_2")
    notify(shop, "sub_2", delivery="evt_2")
    found = subscription(shop)
    assert found is not None and found.provider_subscription_id == "sub_1"
    actions = shop.db.scalars(select(AuditLogEntry.action)).all()
    assert "billing.duplicate_subscription" in actions
    # Once the first one ended, the new one takes over.
    dodo.subscriptions["sub_1"]["status"] = "expired"
    notify(shop, delivery="evt_3")
    notify(shop, "sub_2", delivery="evt_4")
    found = subscription(shop)
    assert found is not None and found.provider_subscription_id == "sub_2"


def test_hourly_check_repairs_a_lost_webhook(
    shop: Team, dodo: FakeDodo, provider: DodoBilling
) -> None:
    dodo.subscribe(workspace_id(shop))
    sync(shop.db, provider, "sub_1", utcnow())
    shop.db.commit()
    dodo.subscriptions["sub_1"]["status"] = "cancelled"
    assert reconcile(shop.db, provider, utcnow()) == 1
    found = subscription(shop)
    assert found is not None and found.status == "ENDED"
    assert reconcile(shop.db, provider, utcnow()) == 0


def test_hourly_check_finds_a_purchase_it_never_heard_of(
    shop: Team, dodo: FakeDodo, provider: DodoBilling
) -> None:
    """Every webhook of the purchase was lost: the customer paid and has nothing yet."""
    dodo.subscribe(workspace_id(shop))
    assert subscription(shop) is None
    assert reconcile(shop.db, provider, utcnow()) == 1
    page = billing(shop).json()
    assert (page["subscription"]["plan"], page["usage"]["limit"]) == ("team", 100)
    assert [i["reference"] for i in page["invoices"]] == ["pay_sub_1"]


def test_a_purchase_for_an_unknown_workspace_changes_nothing(
    shop: Team, dodo: FakeDodo, provider: DodoBilling
) -> None:
    dodo.subscribe(str(uuid.uuid7()))
    assert reconcile(shop.db, provider, utcnow()) == 0
    assert shop.db.scalars(select(Subscription)).all() == []


def test_the_hourly_check_reports_a_duplicate_once_a_day(
    shop: Team, dodo: FakeDodo, provider: DodoBilling
) -> None:
    def reported() -> int:
        actions = shop.db.scalars(select(AuditLogEntry.action)).all()
        return actions.count("billing.duplicate_subscription")

    dodo.subscribe(workspace_id(shop))
    notify(shop)
    dodo.subscribe(workspace_id(shop), "growth", "sub_2")
    for _ in range(3):
        reconcile(shop.db, provider, utcnow())
    assert reported() == 1
    reconcile(shop.db, provider, utcnow() + timedelta(hours=25))
    assert reported() == 2


# The next four need no database.


def test_only_running_subscriptions_to_prisms_plans_are_found(
    dodo: FakeDodo, provider: DodoBilling
) -> None:
    now = utcnow()
    for status in ("active", "on_hold", "past_due", "paused", "pending", "cancelled", "expired"):
        dodo.subscribe("w", sub_id=f"sub_{status}", status=status)
    dodo.subscribe("w", sub_id="sub_strange", status="something-new")  # sync says what is wrong
    dodo.subscribe("w", sub_id="sub_shirt", product_id="pdt_shirt")
    dodo.subscribe("w", sub_id="sub_old", created_at=(now - timedelta(days=40)).isoformat())
    assert provider.running_since(now - timedelta(days=35)) == [
        "sub_active",
        "sub_on_hold",
        "sub_past_due",
        "sub_paused",
        "sub_strange",
    ]


def test_every_page_of_purchases_is_read(dodo: FakeDodo, provider: DodoBilling) -> None:
    for number in range(230):
        dodo.subscribe("w", sub_id=f"sub_{number}")
    assert len(provider.running_since(utcnow() - timedelta(days=1))) == 230
    assert dodo.page_sizes == [100, 100, 30]


@pytest.mark.parametrize(
    "answer", [{}, {"items": {}}, {"items": [{"status": "active"}]}, {"items": ["sub_1"]}]
)
def test_an_unreadable_list_of_purchases_is_refused(answer: dict[str, Any]) -> None:
    transport = httpx.MockTransport(lambda _: httpx.Response(200, json=answer))
    provider = DodoBilling(
        httpx.Client(transport=transport),
        api_key=KEY,
        webhook_secret=WEBHOOK_SECRET,
        products=PRODUCTS,
    )
    with pytest.raises(BillingError):
        provider.running_since(utcnow())


@pytest.mark.parametrize(
    ("running", "asked"),
    [
        (["sub_known", "sub_new"], ["sub_known", "sub_bad", "sub_new"]),
        (BillingError("away", temporary=True), ["sub_known", "sub_bad"]),
    ],
)
def test_the_hourly_check_asks_once_about_each_and_survives_errors(
    monkeypatch: pytest.MonkeyPatch, running: list[str] | BillingError, asked: list[str]
) -> None:
    db, provider = MagicMock(), MagicMock(test_mode=True)
    db.scalars.return_value = ["sub_known", "sub_bad"]
    provider.running_since.side_effect = [running]
    seen = []

    def one(_db: Session, _provider: object, subscription_id: str, _now: datetime) -> uuid.UUID:
        seen.append(subscription_id)
        if subscription_id == "sub_bad":
            raise BillingError("not understood", temporary=False)
        return uuid.uuid7()

    monkeypatch.setattr(service, "sync", one)
    assert reconcile(db, provider, utcnow()) == len(asked) - 1
    assert seen == asked
    db.rollback.assert_called_once()


@pytest.mark.parametrize(
    "change",
    [
        {"status": "something-new"},
        {"product_id": "pdt_other"},
        {"next_billing_date": "2020-01-01T00:00:00Z"},
        {"subscription_id": "sub_other"},
        {"previous_billing_date": None},
    ],
)
def test_answers_prism_does_not_understand_are_not_stored(
    shop: Team, dodo: FakeDodo, provider: DodoBilling, change: dict[str, Any]
) -> None:
    dodo.subscribe(workspace_id(shop), **change)
    with pytest.raises(BillingError):
        sync(shop.db, provider, "sub_1", utcnow())
    shop.db.rollback()
    assert subscription(shop) is None


@pytest.mark.parametrize(
    "url",
    [
        "http://test.checkout.dodopayments.com/x",
        "https://evil.example/dodopayments.com",
        "https://dodopayments.com.evil.example/",
        "https://evildodopayments.com/",
        "https://checkout.dodopayments.com@evil.example/",
        "javascript:alert(1)",
        None,
    ],
)
def test_customers_are_only_sent_to_the_providers_own_site(url: str | None) -> None:
    answer = httpx.Response(200, json={"checkout_url": url})
    http = httpx.Client(transport=httpx.MockTransport(lambda _: answer))
    provider = DodoBilling(http, api_key=KEY, webhook_secret=WEBHOOK_SECRET, products=PRODUCTS)
    with pytest.raises(BillingError):
        provider.checkout_url(uuid.uuid4(), "team", "https://prism.example/")


PUBLISHED = {
    "terms_url": "https://prism.example/terms",
    "privacy_url": "https://prism.example/privacy",
    "refund_url": "https://prism.example/refunds",
    "support_email": "help@prism.example",
}


# --- Safety switches -----------------------------------------------------------------------------


def _billing_settings(**extra: Any) -> Settings:
    values: dict[str, Any] = {
        "database_url": "postgresql+psycopg://u:p@localhost/x_test",
        "billing_provider": "dodo",
        "billing_api_key": KEY.get_secret_value(),
        "billing_webhook_secret": WEBHOOK_SECRET.get_secret_value(),
        "billing_product_team": "pdt_team",
        "billing_product_growth": "pdt_growth",
    }
    return Settings(_env_file=None, **(values | extra))  # type: ignore[call-arg]


def test_live_keys_are_refused_until_live_billing_is_approved() -> None:
    assert _billing_settings().billing_live_approved is False
    live = "dodo_live_" + "k" * 12
    with pytest.raises(ValidationError, match="not approved") as caught:
        _billing_settings(billing_api_key=live)
    assert live not in str(caught.value)
    with pytest.raises(ValidationError, match="PRISM_TERMS_URL, PRISM_PRIVACY_URL"):
        _billing_settings(billing_api_key=live, billing_live_approved=True)
    assert _billing_settings(billing_api_key=live, billing_live_approved=True, **PUBLISHED)


@pytest.mark.parametrize(
    "price", ["10 dollars", "USD 10", "usd 10 per month", "JPY 5.00 per month"]
)
def test_a_price_nobody_can_compare_is_refused(price: str) -> None:
    with pytest.raises(ValidationError, match="must look like"):
        _billing_settings(billing_price_team=price)


@pytest.mark.parametrize(
    ("text", "value"),
    [
        ("USD 29 per month", ("USD", 2900)),
        ("USD 9.50 per month", ("USD", 950)),
        ("JPY 500 per month", ("JPY", 500)),
        ("USD 9.5 per month", None),
    ],
)
def test_prices_are_read_in_the_smallest_unit(text: str, value: tuple[str, int] | None) -> None:
    assert read_price(text) == value


@pytest.mark.parametrize(
    "missing", ["billing_api_key", "billing_webhook_secret", "billing_product_team"]
)
def test_half_configured_billing_does_not_start(missing: str) -> None:
    with pytest.raises(ValidationError):
        _billing_settings(**{missing: ""})


@pytest.mark.parametrize("secret", ["whsec_", "whsec_c2hvcnQ=", "whsec_not base64", "copied-wrong"])
def test_a_webhook_secret_that_can_never_work_does_not_start(secret: str) -> None:
    with pytest.raises(ValidationError, match="PRISM_BILLING_WEBHOOK_SECRET") as caught:
        _billing_settings(billing_webhook_secret=secret)
    assert secret == "whsec_" or secret not in str(caught.value)


# --- Agreements recorded by the operator ---------------------------------------------------------


def _admin(db: Session, settings: Settings, *argv: str) -> Any:
    result = run(_parser().parse_args(list(argv)), db, settings)
    db.commit()
    db.expire_all()
    return result


def test_operator_records_a_paid_agreement_and_its_invoice(
    acme: Team,  # noqa: F811
) -> None:
    until = (date.today() + timedelta(days=90)).isoformat()
    _admin(acme.db, acme.settings, "set-plan", "acme", "team", "--until", until)
    _admin(acme.db, acme.settings, "record-invoice", "acme", "INV-1", "4900", "USD")
    _admin(
        acme.db, acme.settings, "record-invoice", "acme", "INV-1", "4900", "USD", "--status", "PAID"
    )
    acme.back_to("alice")
    page = billing(acme).json()
    assert page["usage"]["limit"] == 100
    assert page["subscription"]["self_service"] is False
    assert [(i["reference"], i["status"]) for i in page["invoices"]] == [("INV-1", "PAID")]
    assert billing(acme, "/cancel", "POST").status_code == 409
    with pytest.raises(AdminError):
        _admin(acme.db, acme.settings, "record-invoice", "acme", "INV-1", "1", "USD")
    _admin(acme.db, acme.settings, "end-plan", "acme")
    assert billing(acme).json()["usage"]["plan"] == "evaluation"


def test_recorded_agreement_ends_on_its_date_without_slack(acme: Team) -> None:  # noqa: F811
    until = (date.today() + timedelta(days=5)).isoformat()
    _admin(acme.db, acme.settings, "set-plan", "acme", "team", "--until", until)
    acme.db.execute(
        update(Subscription).values(
            period_start=utcnow() - timedelta(days=40), period_end=utcnow() - timedelta(minutes=1)
        )
    )
    acme.back_to("alice")
    assert billing(acme).json()["usage"]["plan"] == "evaluation"


def test_operator_cannot_overwrite_an_online_subscription(shop: Team, dodo: FakeDodo) -> None:
    dodo.subscribe(workspace_id(shop))
    notify(shop)
    until = (date.today() + timedelta(days=5)).isoformat()
    for argv in (("set-plan", "acme", "team", "--until", until), ("end-plan", "acme")):
        with pytest.raises(AdminError):
            _admin(shop.db, shop.settings, *argv)
    with pytest.raises(AdminError):
        _admin(shop.db, shop.settings, "delete-workspace", "acme", "--yes")


def test_operator_can_replace_a_missing_owner(acme: Team) -> None:  # noqa: F811
    _admin(acme.db, acme.settings, "set-role", "acme", "bob", "OWNER")
    acme.back_to("bob")
    assert billing(acme).status_code == 200
    with pytest.raises(AdminError):
        _admin(acme.db, acme.settings, "set-role", "acme", "nobody", "OWNER")


# --- Refunds, unfinished purchases, and the step from test mode to real payments -----------------


@pytest.mark.parametrize(
    ("change", "shown"),
    [
        ({"refund_status": "full"}, "REFUNDED"),
        ({"refund_status": "partial"}, "PARTIAL"),
        ({"dispute_status": "dispute_lost"}, "REFUNDED"),
        ({"dispute_status": "dispute_opened"}, "PAID"),
        ({"dispute_status": "dispute_won"}, "PAID"),
    ],
)
def test_a_refund_after_the_end_reaches_the_history(
    shop: Team, dodo: FakeDodo, change: dict[str, str], shown: str
) -> None:
    dodo.subscribe(workspace_id(shop))
    notify(shop)
    dodo.subscriptions["sub_1"]["status"] = "cancelled"
    notify(shop, kind="subscription.cancelled", delivery="evt_2")
    dodo.payments["sub_1"][0] |= change
    # Such an event names the payment only.
    kind = "refund.succeeded" if "refund_status" in change else "dispute.lost"
    assert notify(shop, None, kind, "evt_3", payment_id="pay_sub_1") == 204
    (invoice,) = billing(shop).json()["invoices"]
    assert (invoice["status"], invoice["amount_minor"]) == (shown, 1234)


def test_an_unfinished_purchase_blocks_only_for_a_while(shop: Team, dodo: FakeDodo) -> None:
    ws = workspace_id(shop)
    dodo.subscribe(ws, status="pending", previous_billing_date=datetime.now(UTC).isoformat())
    notify(shop)
    assert billing(shop, "/checkout", "POST", json={"plan": "team"}).status_code == 409
    long_ago = utcnow() - timedelta(hours=2)
    shop.db.execute(update(Subscription).values(period_start=long_ago))
    shop.db.commit()
    assert billing(shop, "/checkout", "POST", json={"plan": "team"}).status_code == 200
    # The second attempt was paid: it counts, and the first one is not a duplicate of it.
    dodo.subscribe(ws, "growth", "sub_2")
    notify(shop, "sub_2", delivery="evt_2")
    found = subscription(shop)
    assert found is not None and (found.provider_subscription_id, found.status) == (
        "sub_2",
        "ACTIVE",
    )
    actions = shop.db.scalars(select(AuditLogEntry.action)).all()
    assert "billing.duplicate_subscription" not in actions


def test_both_payments_of_a_double_purchase_are_shown(shop: Team, dodo: FakeDodo) -> None:
    ws = workspace_id(shop)
    dodo.subscribe(ws)
    notify(shop)
    dodo.subscribe(ws, "growth", "sub_2")
    notify(shop, "sub_2", delivery="evt_2")
    shown = {i["reference"] for i in billing(shop).json()["invoices"]}
    assert shown == {"pay_sub_1", "pay_sub_2"}


def _live(dodo: FakeDodo) -> DodoBilling:
    def answer(request: httpx.Request) -> httpx.Response:
        assert request.url.host == "live.dodopayments.com"
        request.url = request.url.copy_with(host="test.dodopayments.com")
        request.headers["Authorization"] = f"Bearer {KEY.get_secret_value()}"
        return dodo.handler(request)

    return DodoBilling(
        httpx.Client(transport=httpx.MockTransport(answer)),
        api_key=SecretStr("dodo_live_" + "k" * 12),
        webhook_secret=WEBHOOK_SECRET,
        products=PRODUCTS,
    )


def test_what_was_bought_in_test_mode_is_worth_nothing_afterwards(
    shop: Team, dodo: FakeDodo
) -> None:
    ws = workspace_id(shop)
    dodo.subscribe(ws)
    notify(shop)
    live_dodo = FakeDodo()
    live = _live(live_dodo)
    app: Any = shop.client.app
    app.dependency_overrides[get_billing] = lambda: live
    # Even before the first hourly check, the test purchase neither blocks nor can be managed.
    page = billing(shop).json()
    assert (page["test_mode"], page["invoices"]) == (False, [])
    assert billing(shop, "/portal", "POST").status_code == 409
    assert billing(shop, "/cancel", "POST").status_code == 409
    assert billing(shop, "/checkout", "POST", json={"plan": "team"}).status_code == 200
    assert reconcile(shop.db, live, utcnow()) == 0
    assert billing(shop).json()["usage"]["plan"] == "evaluation"
    live_dodo.subscribe(ws, "growth", "sub_live")
    sync(shop.db, live, "sub_live", utcnow())
    shop.db.commit()
    page = billing(shop).json()
    assert page["usage"]["plan"] == "growth"
    assert [i["reference"] for i in page["invoices"]] == ["pay_sub_live"]


def test_a_real_subscription_survives_a_switch_back_to_test_mode(
    shop: Team, dodo: FakeDodo, provider: DodoBilling
) -> None:
    dodo.subscribe(workspace_id(shop))
    sync(shop.db, _live(dodo), "sub_1", utcnow())
    shop.db.commit()
    reconcile(shop.db, provider, utcnow())
    found = subscription(shop)
    assert found is not None and (found.provider, found.status) == ("dodo", "ACTIVE")
    assert billing(shop, "/checkout", "POST", json={"plan": "team"}).status_code == 409


def test_the_legal_pages_are_linked(shop: Team) -> None:
    app: Any = shop.client.app
    app.state.settings = app.state.settings.model_copy(update=PUBLISHED)
    page = billing(shop).json()
    assert (page["terms_url"], page["refund_url"]) == (
        PUBLISHED["terms_url"],
        PUBLISHED["refund_url"],
    )
    assert shop.client.get("/api/about").json()["privacy_url"] == PUBLISHED["privacy_url"]
