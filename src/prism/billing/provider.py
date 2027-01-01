"""What PRISM needs from a payment provider, whichever one it is.

PRISM never sees a card number: customers pay on the provider's own pages. A webhook only says
"look again": the state that counts is always the provider's answer to ``fetch``.
"""

import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Protocol


class BillingError(Exception):
    """The provider refused or did not answer. Holds no key and no response body."""

    def __init__(self, message: str, *, temporary: bool) -> None:
        super().__init__(message)
        self.temporary = temporary


class BadSignatureError(Exception):
    """A webhook that did not come from the provider, or is too old."""


@dataclass(frozen=True)
class SubscriptionState:
    """One subscription as the provider reports it now."""

    subscription_id: str
    customer_id: str | None
    workspace_id: uuid.UUID | None  # what PRISM attached at checkout
    plan: str
    next_plan: str | None
    status: str  # one of SUBSCRIPTION_STATUSES
    period_start: datetime
    period_end: datetime
    cancel_at_period_end: bool


@dataclass(frozen=True)
class Payment:
    reference: str
    status: str  # one of INVOICE_STATUSES
    amount_minor: int
    currency: str
    at: datetime


@dataclass(frozen=True)
class WebhookEvent:
    delivery_id: str
    kind: str
    subscription_id: str | None  # None: nothing PRISM needs to act on
    # A refund or a dispute names only the payment; ``subscription_of`` finds the rest.
    payment_id: str | None = None


class BillingProvider(Protocol):
    # Stored with every record. Test mode has a name of its own, so that nothing bought there can
    # be mistaken for a real purchase.
    name: str
    test_mode: bool

    def plans(self) -> tuple[str, ...]:
        """The plans a customer can buy."""

    def checkout_url(self, workspace_id: uuid.UUID, plan: str, return_url: str) -> str: ...

    def portal_url(self, customer_id: str, return_url: str) -> str: ...

    def change_plan(self, subscription_id: str, plan: str, *, now: bool) -> None:
        """``now``: charge the difference at once. Otherwise change at the next renewal."""

    def keep_plan(self, subscription_id: str) -> None:
        """Drop a change that is waiting for the next renewal."""

    def set_cancel(self, subscription_id: str, *, cancel: bool) -> None: ...

    def fetch(self, subscription_id: str) -> SubscriptionState: ...

    def running_since(self, since: datetime) -> list[str]:
        """Subscriptions to PRISM's plans that were bought after ``since`` and have not ended."""

    def payments(self, subscription_id: str) -> list[Payment]: ...

    def subscription_of(self, payment_id: str) -> str | None: ...

    def read_webhook(self, headers: Mapping[str, str], body: bytes) -> WebhookEvent: ...
