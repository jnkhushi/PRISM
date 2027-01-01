"""Dodo Payments adapter (hosted checkout, merchant of record).

Written from the provider's API reference and OpenAPI files, read on 2026-12-15, 2026-12-29
and 2027-01-01: https://docs.dodopayments.com/api-reference and .../developer-resources/webhooks. It
has not run against the real service yet: that needs an account, which the project owner must open.
``docs/BILLING.md`` lists what to check in test mode first.

Webhooks follow the Standard Webhooks specification: HMAC-SHA256 over ``id.timestamp.body``.
"""

import base64
import hashlib
import hmac
import json
import re
import time
import uuid
from collections.abc import Callable, Mapping
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlsplit

import httpx
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, SecretStr, ValidationError

from prism.billing.provider import (
    BadSignatureError,
    BillingError,
    Payment,
    SubscriptionState,
    WebhookEvent,
)
from prism.core.crypto import webhook_key

TEST_HOST = "https://test.dodopayments.com"
LIVE_HOST = "https://live.dodopayments.com"
LIVE_NAME = "dodo"
TEST_NAME = "dodo_test"
TIMEOUT_SECONDS = 15.0
WEBHOOK_TOLERANCE_SECONDS = 300
PAGE_SIZE = 100  # the most the provider returns at once
MAX_PAGES = 20
ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,120}$")

STATUS = {
    "pending": "PENDING",
    "active": "ACTIVE",
    "past_due": "PAST_DUE",
    "on_hold": "PAST_DUE",
    "paused": "PAUSED",
    "cancelled": "ENDED",
    "failed": "ENDED",
    "expired": "ENDED",
}


class _Model(BaseModel):
    model_config = ConfigDict(extra="ignore", frozen=True)


class _Customer(_Model):
    customer_id: str


class _ScheduledChange(_Model):
    product_id: str


class _Subscription(_Model):
    subscription_id: str
    status: str
    product_id: str
    customer: _Customer | None = None
    previous_billing_date: AwareDatetime
    next_billing_date: AwareDatetime
    cancel_at_next_billing_date: bool = False
    scheduled_change: _ScheduledChange | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class _ListedSubscription(_Model):
    subscription_id: str = Field(pattern=ID_RE.pattern)
    status: str
    product_id: str


class _Payment(_Model):
    payment_id: str
    status: str | None = None
    total_amount: int = Field(ge=0)
    currency: str = Field(min_length=3, max_length=3)
    refund_status: str | None = None
    dispute_status: str | None = None
    created_at: AwareDatetime
    metadata: dict[str, Any] = Field(default_factory=dict)

    def outcome(self) -> str:
        if self.status != "succeeded":
            return "FAILED"
        # A lost or accepted dispute gives the money back as a full refund does.
        if self.refund_status == "full" or self.dispute_status in (
            "dispute_lost",
            "dispute_accepted",
        ):
            return "REFUNDED"
        return "PARTIAL" if self.refund_status == "partial" else "PAID"


class _PaymentOwner(_Model):
    subscription_id: str | None = None


class _Price(_Model):
    type: str
    price: int | None = None
    currency: str | None = None
    payment_frequency_count: int | None = None
    payment_frequency_interval: str | None = None
    trial_period_days: int = 0


class Product(_Model):
    """What the provider would charge for one product."""

    product_id: str
    price: _Price


class Endpoint(_Model):
    """Where the provider sends its webhooks."""

    url: str
    disabled: bool | None = None
    filter_types: list[str] | None = None


class DodoBilling:
    def __init__(
        self,
        http: httpx.Client,
        *,
        api_key: SecretStr,
        webhook_secret: SecretStr,
        products: Mapping[str, str],
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._http = http
        self._key = api_key
        self._secret = webhook_secret
        self._products = dict(products)  # plan -> product ID
        self._clock = clock
        self.test_mode = api_key.get_secret_value().startswith("dodo_test_")
        self.name = TEST_NAME if self.test_mode else LIVE_NAME
        self._base = TEST_HOST if self.test_mode else LIVE_HOST

    def plans(self) -> tuple[str, ...]:
        return tuple(self._products)

    # --- Calls ---------------------------------------------------------------------------------

    def checkout_url(self, workspace_id: uuid.UUID, plan: str, return_url: str) -> str:
        body = {
            "product_cart": [{"product_id": self._products[plan], "quantity": 1}],
            "metadata": {"workspace_id": str(workspace_id)},
            "return_url": return_url,
        }
        return _hosted_url(self._call("POST", "/checkouts", body).get("checkout_url"))

    def portal_url(self, customer_id: str, return_url: str) -> str:
        answer = self._call(
            "POST",
            f"/customers/{_id(customer_id)}/customer-portal/session",
            params={"return_url": return_url},
        )
        return _hosted_url(answer.get("link"))

    def change_plan(self, subscription_id: str, plan: str, *, now: bool) -> None:
        self._call(
            "POST",
            f"/subscriptions/{_id(subscription_id)}/change-plan",
            {
                "product_id": self._products[plan],
                "quantity": 1,
                "proration_billing_mode": "prorated_immediately" if now else "full_immediately",
                "effective_at": "immediately" if now else "next_billing_date",
                # The bigger plan starts only once it is paid for.
                "on_payment_failure": "prevent_change",
                "cancel_scheduled_change_plan": True,
            },
        )

    def keep_plan(self, subscription_id: str) -> None:
        self._call("DELETE", f"/subscriptions/{_id(subscription_id)}/change-plan/scheduled")

    def set_cancel(self, subscription_id: str, *, cancel: bool) -> None:
        self._call(
            "PATCH",
            f"/subscriptions/{_id(subscription_id)}",
            {"cancel_at_next_billing_date": cancel},
        )

    def fetch(self, subscription_id: str) -> SubscriptionState:
        raw = self._call("GET", f"/subscriptions/{_id(subscription_id)}")
        sub = _parse(_Subscription, raw)
        status = STATUS.get(sub.status)
        if sub.subscription_id != subscription_id or status is None:
            raise BillingError("the payment provider returned an unknown state", temporary=False)
        start, end = sub.previous_billing_date, sub.next_billing_date
        if end <= start:
            if status in ("ACTIVE", "PAST_DUE"):
                raise BillingError("the subscription has no valid period", temporary=False)
            end = start + timedelta(days=1)  # not in use, so the dates mean nothing
        change = sub.scheduled_change
        return SubscriptionState(
            subscription_id=sub.subscription_id,
            customer_id=sub.customer.customer_id if sub.customer else None,
            workspace_id=_workspace(sub.metadata) or self._workspace_from_payments(subscription_id),
            plan=self._plan(sub.product_id),
            next_plan=self._plan(change.product_id) if change else None,
            status=status,
            period_start=start,
            period_end=end,
            cancel_at_period_end=sub.cancel_at_next_billing_date,
        )

    def running_since(self, since: datetime) -> list[str]:
        found = []
        for page in range(MAX_PAGES):
            params = {
                "created_at_gte": since.astimezone(UTC).isoformat(),
                "page_size": str(PAGE_SIZE),
                "page_number": str(page),  # the first page is 0
            }
            items = self._call("GET", "/subscriptions", params=params).get("items")
            if not isinstance(items, list):
                raise BillingError("the payment provider returned an unknown list", temporary=False)
            listed = [_parse(_ListedSubscription, item) for item in items]
            found += [
                s.subscription_id
                for s in listed
                # The account may sell other things, too. Those are none of PRISM's business.
                if s.product_id in self._products.values()
                and STATUS.get(s.status) not in ("PENDING", "ENDED")
            ]
            if len(items) < PAGE_SIZE:
                break
        return found

    def payments(self, subscription_id: str) -> list[Payment]:
        return [
            Payment(
                reference=p.payment_id,
                status=p.outcome(),
                amount_minor=p.total_amount,
                currency=p.currency.upper(),
                at=p.created_at.astimezone(UTC),
            )
            for p in self._payments(subscription_id)
            if p.status in ("succeeded", "failed")
        ]

    def subscription_of(self, payment_id: str) -> str | None:
        raw = self._call("GET", f"/payments/{_id(payment_id)}")
        return _parse(_PaymentOwner, raw).subscription_id

    def product(self, product_id: str) -> Product:
        return _parse(Product, self._call("GET", f"/products/{_id(product_id)}"))

    def endpoints(self) -> list[Endpoint]:
        """The registered webhooks, the first 100 of them."""
        items = self._call("GET", "/webhooks", params={"limit": "100"}).get("data")
        if not isinstance(items, list):
            raise BillingError("the payment provider returned an unknown list", temporary=False)
        return [_parse(Endpoint, item) for item in items]

    # --- Webhooks ------------------------------------------------------------------------------

    def read_webhook(self, headers: Mapping[str, str], body: bytes) -> WebhookEvent:
        delivery_id = headers.get("webhook-id", "")
        stamp = headers.get("webhook-timestamp", "")
        if not ID_RE.fullmatch(delivery_id) or not re.fullmatch(r"\d{1,12}", stamp):
            raise BadSignatureError
        if abs(self._clock() - int(stamp)) > WEBHOOK_TOLERANCE_SECONDS:
            raise BadSignatureError
        expected = sign(self._secret, delivery_id, stamp, body)
        sent = headers.get("webhook-signature", "").split(" ")
        if not any(hmac.compare_digest(expected.encode(), s.encode()) for s in sent):
            raise BadSignatureError
        try:
            event = json.loads(body)
        except ValueError:
            raise BadSignatureError from None
        data = event.get("data") if isinstance(event, dict) else None
        kind = str(event.get("type", "")) if isinstance(event, dict) else ""

        def named(field: str) -> str | None:
            found = data.get(field) if isinstance(data, dict) else None
            return found if isinstance(found, str) and ID_RE.fullmatch(found) else None

        return WebhookEvent(
            delivery_id,
            kind[:64],
            named("subscription_id") if kind.startswith(("subscription.", "payment.")) else None,
            named("payment_id") if kind.startswith(("refund.", "dispute.")) else None,
        )

    # --- Plumbing ------------------------------------------------------------------------------

    def _plan(self, product_id: str) -> str:
        for plan, product in self._products.items():
            if product == product_id:
                return plan
        raise BillingError("the subscription is for a product PRISM does not sell", temporary=False)

    def _payments(self, subscription_id: str) -> list[_Payment]:
        raw = self._call(
            "GET", "/payments", params={"subscription_id": _id(subscription_id), "page_size": "100"}
        )
        items = raw.get("items")
        if not isinstance(items, list):
            raise BillingError("the payment provider returned an unknown list", temporary=False)
        return [_parse(_Payment, item) for item in items]

    def _workspace_from_payments(self, subscription_id: str) -> uuid.UUID | None:
        """The reference documents checkout metadata on the payment, so look there as well."""
        for payment in self._payments(subscription_id):
            if (found := _workspace(payment.metadata)) is not None:
                return found
        return None

    def _call(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
        params: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        headers = {"Authorization": f"Bearer {self._key.get_secret_value()}"}
        try:
            response = self._http.request(
                method,
                self._base + path,
                json=body,
                params=params,
                headers=headers,
                timeout=TIMEOUT_SECONDS,
            )
        except httpx.HTTPError as exc:
            raise BillingError(
                f"could not reach the payment provider ({type(exc).__name__})", temporary=True
            ) from None
        status = response.status_code
        if not response.is_success:
            raise BillingError(
                f"the payment provider answered HTTP {status}",
                temporary=status == 429 or status >= 500,
            )
        try:
            answer = response.json() if response.content else {}
        except ValueError:
            answer = None
        if not isinstance(answer, dict):
            raise BillingError("the payment provider returned no JSON object", temporary=False)
        return answer


def sign(secret: SecretStr, delivery_id: str, stamp: str, body: bytes) -> str:
    key = webhook_key(secret)
    if key is None:
        raise BadSignatureError
    digest = hmac.new(key, f"{delivery_id}.{stamp}.".encode() + body, hashlib.sha256).digest()
    return "v1," + base64.b64encode(digest).decode()


def _id(value: str) -> str:
    if not ID_RE.fullmatch(value):
        raise BillingError("not a valid payment provider ID", temporary=False)
    return value


def _hosted_url(value: object) -> str:
    """Only ever send a customer to the provider's own site."""
    if isinstance(value, str):
        parts = urlsplit(value)
        host = parts.hostname or ""
        if parts.scheme == "https" and host.endswith(".dodopayments.com") and not parts.username:
            return value
    raise BillingError("the payment provider returned no usable link", temporary=False)


def _workspace(metadata: dict[str, Any]) -> uuid.UUID | None:
    try:
        return uuid.UUID(str(metadata.get("workspace_id")))
    except ValueError:
        return None


def _parse[M: BaseModel](model: type[M], raw: Any) -> M:
    try:
        return model.model_validate(raw)
    except ValidationError:
        raise BillingError(
            "the payment provider returned a record PRISM does not understand", temporary=False
        ) from None
