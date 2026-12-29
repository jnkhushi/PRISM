"""``prism-billing-check`` against a simulated provider. No network, no database."""

from typing import Any

import httpx
import pytest

from prism.billing import check
from prism.core.config import Settings

URL = "https://prism.example/api/webhooks/billing"
KEY = "dodo_test_" + "k" * 12


def product(price: int = 2900, **extra: Any) -> dict[str, Any]:
    return {
        "product_id": "pdt",
        "is_recurring": True,
        "price": {
            "type": "recurring_price",
            "price": price,
            "currency": "USD",
            "payment_frequency_count": 1,
            "payment_frequency_interval": "Month",
            "trial_period_days": 0,
            **extra,
        },
    }


def run(
    capsys: pytest.CaptureFixture[str],
    products: dict[str, Any] | None = None,
    hooks: list[dict[str, Any]] | None = None,
    **extra: Any,
) -> tuple[int, str]:
    known = {"pdt_team": product(), "pdt_growth": product(9900)} | (products or {})
    asked: list[httpx.Request] = []

    def answer(request: httpx.Request) -> httpx.Response:
        asked.append(request)
        assert request.url.host == "test.dodopayments.com"
        if request.url.path == "/webhooks":
            return httpx.Response(200, json={"data": [{"url": URL}] if hooks is None else hooks})
        found = known.get(request.url.path.removeprefix("/products/"))
        return httpx.Response(200, json=found) if found else httpx.Response(404)

    values: dict[str, Any] = {
        "database_url": "not-used",
        "github_oauth_redirect_url": "https://prism.example/api/auth/github/callback",
        "billing_provider": "dodo",
        "billing_api_key": KEY,
        "billing_webhook_secret": "whsec_" + "c2lnbmluZy1rZXktZm9yLXRlc3Rz",
        "billing_product_team": "pdt_team",
        "billing_product_growth": "pdt_growth",
        "billing_price_team": "USD 29 per month",
        "billing_price_growth": "USD 99 per month",
    }
    settings = Settings(_env_file=None, **(values | extra))  # type: ignore[call-arg]
    with check.make_client(httpx.MockTransport(answer)) as http:
        code = check.run(settings, http)
    assert all(r.method == "GET" for r in asked)
    shown = capsys.readouterr().out
    assert KEY not in shown
    return code, shown


def test_matching_setup_passes(capsys: pytest.CaptureFixture[str]) -> None:
    code, shown = run(capsys)
    assert code == 0 and "FAIL" not in shown
    assert "test mode" in shown and "charges USD 29 per month" in shown


@pytest.mark.parametrize(
    ("wrong", "says"),
    [
        (product(2800), "costs 2800 USD"),
        (product(currency="EUR"), "costs 2900 EUR"),
        (product(payment_frequency_interval="Year"), "not charged every month"),
        (product(payment_frequency_count=3), "not charged every month"),
        (product(trial_period_days=14), "trial of 14 days"),
        ({"product_id": "pdt", "price": {"type": "one_time_price", "price": 2900}}, "not a sub"),
        ({"nothing": "known"}, "does not understand"),
    ],
)
def test_a_product_that_charges_something_else_fails(
    capsys: pytest.CaptureFixture[str], wrong: dict[str, Any], says: str
) -> None:
    code, shown = run(capsys, {"pdt_team": wrong})
    assert code == 1 and says in shown


@pytest.mark.parametrize(
    ("hooks", "says"),
    [
        ([], "none is registered"),
        ([{"url": "https://other.example/api/webhooks/billing"}], "none is registered"),
        ([{"url": URL, "disabled": True}], "switched off"),
        ([{"url": URL, "filter_types": ["payment.succeeded"]}], "subscription.active"),
    ],
)
def test_a_webhook_that_would_stay_silent_fails(
    capsys: pytest.CaptureFixture[str], hooks: list[dict[str, Any]], says: str
) -> None:
    code, shown = run(capsys, hooks=hooks)
    assert code == 1 and says in shown


def test_missing_pieces_are_named(capsys: pytest.CaptureFixture[str]) -> None:
    code, shown = run(capsys, billing_price_growth="", billing_product_team="pdt_gone")
    assert code == 1
    assert "PRISM_BILLING_PRICE_GROWTH is not set" in shown and "HTTP 404" in shown
    code, shown = run(capsys, billing_provider="none")
    assert code == 1 and "not configured" in shown


def test_the_client_cannot_change_anything() -> None:
    with check.make_client(httpx.MockTransport(lambda _: httpx.Response(200))) as http:
        for method in ("POST", "PATCH", "PUT", "DELETE"):
            with pytest.raises(check.ForbiddenRequestError):
                http.request(method, "https://test.dodopayments.com/products")
