"""``prism-billing-check``: compare the payment provider's setup with what PRISM shows customers.

prism-billing-check

It reads the products and webhooks of the configured Dodo Payments account. It creates nothing,
changes nothing and charges nobody: the HTTP client refuses every request that is not a read. It
needs no database and prints no secrets.

A wrong price here means that customers pay something else than they were shown, so run it after
every change to a product, a price or a key, and before the first real payment.

Exit code: 0 if nothing failed, 1 if something did. See docs/BILLING.md.
"""

import argparse
from urllib.parse import urlsplit

import httpx
from pydantic import SecretStr, ValidationError

from prism.billing.dodo import DodoBilling, Endpoint, Product
from prism.billing.plans import PLANS, read_price
from prism.billing.provider import BillingError
from prism.core.config import Settings
from prism.core.logging import hide_values, scrub

# What PRISM acts on. A webhook limited to other events would leave it an hour behind.
NEEDED_EVENTS = (
    "subscription.active",
    "subscription.renewed",
    "subscription.on_hold",
    "subscription.past_due",
    "subscription.cancelled",
    "subscription.expired",
    "subscription.plan_changed",
    "payment.succeeded",
    "payment.failed",
    "refund.succeeded",
    "dispute.lost",
    "dispute.accepted",
)


class ForbiddenRequestError(RuntimeError):
    """This command tried to send something other than a read."""


def make_client(transport: httpx.BaseTransport | None = None) -> httpx.Client:
    def only_reads(request: httpx.Request) -> None:
        if request.method != "GET":
            raise ForbiddenRequestError("a request that is not read-only was refused")

    return httpx.Client(
        transport=transport, follow_redirects=False, event_hooks={"request": [only_reads]}
    )


def product_problems(product: Product, shown: str) -> list[str]:
    """How the provider's price differs from the text customers see. Empty: they agree."""
    price = product.price
    if price.type != "recurring_price":
        return ["it is not a subscription with a fixed price"]
    problems = []
    if (price.payment_frequency_count, (price.payment_frequency_interval or "").lower()) != (
        1,
        "month",
    ):
        problems.append("it is not charged every month")
    if price.trial_period_days:
        problems.append(f"it has a trial of {price.trial_period_days} days, which PRISM never says")
    if (price.currency, price.price) != read_price(shown):
        problems.append(f"it costs {price.price} {price.currency} (smallest unit)")
    return problems


def webhook_problems(endpoints: list[Endpoint], url: str) -> list[str]:
    mine = [e for e in endpoints if e.url.rstrip("/") == url]
    if not mine:
        return [f"none is registered for {url}"]
    if all(e.disabled for e in mine):
        return ["it is switched off"]
    # No filter means every event.
    if any(not e.disabled and not e.filter_types for e in mine):
        return []
    sent = {kind for e in mine if not e.disabled for kind in e.filter_types or ()}
    missing = [kind for kind in NEEDED_EVENTS if kind not in sent]
    return [f"it does not send {', '.join(missing)}"] if missing else []


def webhook_url(settings: Settings) -> str:
    """The API is reached at the address GitHub sends people back to."""
    parts = urlsplit(settings.github_oauth_redirect_url)
    return f"{parts.scheme}://{parts.netloc}/api/webhooks/billing"


def run(settings: Settings, http: httpx.Client) -> int:
    failed = 0

    def say(name: str, problems: list[str], fine: str) -> None:
        nonlocal failed
        failed += bool(problems)
        text = "; ".join(problems) or fine
        line = scrub(f"[{'FAIL' if problems else 'PASS'}] {name}: {text}")
        print("".join(c if c.isprintable() else "?" for c in line), flush=True)

    if (
        settings.billing_provider != "dodo"
        or settings.billing_api_key is None
        or settings.billing_webhook_secret is None
    ):
        say("Settings", ["online payment is not configured"], "")
        return 1
    dodo = DodoBilling(
        http,
        api_key=settings.billing_api_key,
        webhook_secret=settings.billing_webhook_secret,
        products=settings.billing_products,
    )
    mode = "test mode, no money moves" if dodo.test_mode else "LIVE MODE, real payments"
    say("Settings", [], mode)
    prices = settings.billing_prices
    for plan, product_id in settings.billing_products.items():
        name = f"{PLANS[plan].name} plan"
        shown = prices.get(plan)
        if shown is None:
            say(name, [f"PRISM_BILLING_PRICE_{plan.upper()} is not set, so nobody can buy it"], "")
            continue
        try:
            say(name, product_problems(dodo.product(product_id), shown), f"charges {shown}")
        except BillingError as exc:
            say(name, [str(exc)], "")
    try:
        say("Webhook", webhook_problems(dodo.endpoints(), webhook_url(settings)), "registered")
    except BillingError as exc:
        say("Webhook", [str(exc)], "")
    print("This compares settings only. Buy a plan in test mode to prove the rest.")
    return 1 if failed else 0


def main(argv: list[str] | None = None) -> int:
    argparse.ArgumentParser(
        prog="prism-billing-check",
        description="Compare the payment provider's setup with PRISM's. Reads only.",
    ).parse_args(argv)
    try:
        settings = Settings(database_url=SecretStr("not-used-by-this-command"))
    except ValidationError as exc:
        # The messages are PRISM's own; the values are hidden by ``Settings``.
        for problem in exc.errors(include_input=False, include_url=False):
            print(f"[FAIL] Settings: {problem['msg']}")
        return 1
    hide_values(settings.secret_values())
    with make_client() as http:
        return run(settings, http)


if __name__ == "__main__":
    raise SystemExit(main())
