"""Team, billing, settings, help and first-steps pages, run with Streamlit's AppTest."""

import json
from collections.abc import Iterator
from typing import Any

import httpx
import pytest
from streamlit.testing.v1 import AppTest
from test_review_ui import _click, _html, _open, api  # noqa: F401  (api is a fixture)
from ui_fake import CSRF, HOSTILE_TITLE, WORKSPACE_ID, FakePrismApi, problem, usage, workspace

from prism_ui.workspace_views import money

ALICE_ID = "01a24fe6-0001-7263-8bd2-e8598d66df12"
BOB_ID = "01a24fe6-0002-7263-8bd2-e8598d66df12"
WS = f"/api/workspaces/{WORKSPACE_ID}"


def member(user_id: str, login: str, role: str, **extra: Any) -> dict[str, Any]:
    at = "2026-12-01T00:00:00Z"
    return {
        "user_id": user_id,
        "login": login,
        "role": role,
        "removed": False,
        "is_me": False,
        "joined_at": at,
        "confirmed_at": at,
        **extra,
    }


def billing(**extra: Any) -> dict[str, Any]:
    plan = {"monthly_reviews": 100, "summary": "For a small team.", "price": "USD 1 per month"}
    return {
        "online_payments": True,
        "test_mode": True,
        "usage": usage(),
        "plans": [
            {"id": "team", "name": "Team", "can_buy": True, **plan},
            {"id": "growth", "name": "Growth", "can_buy": True, **plan},
        ],
        "subscription": None,
        "invoices": [],
        **extra,
    }


def subscription(**extra: Any) -> dict[str, Any]:
    return {
        "plan": "team",
        "next_plan": None,
        "status": "ACTIVE",
        "self_service": True,
        "period_start": "2026-12-01T00:00:00Z",
        "period_end": "2027-01-01T00:00:00Z",
        "cancel_at_period_end": False,
        **extra,
    }


@pytest.fixture
def owner(api: FakePrismApi) -> Iterator[FakePrismApi]:  # noqa: F811
    mine = workspace(my_role="OWNER", status="ACTIVE")
    api.routes["GET /api/workspaces"] = {"items": [mine]}
    api.routes[f"GET {WS}/members"] = {
        "items": [
            member(ALICE_ID, "alice", "OWNER", is_me=True),
            member(BOB_ID, "bob", "MEMBER"),
        ]
    }
    api.routes[f"GET {WS}/activity"] = {
        "items": [
            {
                "at": "2026-12-01T00:00:00Z",
                "action": "audit.create",
                "outcome": "success",
                "actor": "bob",
                "details": {"repository": HOSTILE_TITLE},
            }
        ]
    }
    api.routes[f"GET {WS}/billing"] = billing()
    yield api


def labels(at: AppTest) -> set[str]:
    return {b.label for b in at.button}


def sent(api: FakePrismApi, method: str, path: str) -> dict[str, Any]:  # noqa: F811
    request = next(r for r in api.requests if (r.method, r.url.path) == (method, path))
    assert request.headers["X-CSRF-Token"] == CSRF
    body: dict[str, Any] = json.loads(request.content) if request.content else {}
    return body


# --- Team ----------------------------------------------------------------------------------------


def test_owner_changes_a_role_and_removes_a_member(owner: FakePrismApi) -> None:
    path = f"{WS}/members/{BOB_ID}"
    owner.routes[f"PATCH {path}"] = member(BOB_ID, "bob", "ADMIN")
    owner.routes[f"DELETE {path}"] = httpx.Response(204)
    at = _open(view="team")
    at.selectbox[0].set_value(BOB_ID).run()
    at.selectbox(key=f"role-{BOB_ID}").set_value("ADMIN").run()
    at = _click(at, "Save role")
    assert sent(owner, "PATCH", path) == {"role": "ADMIN"}
    assert "Role changed" in _html(at)
    at.selectbox[0].set_value(BOB_ID).run()
    at.checkbox(key=f"remove-{BOB_ID}").check().run()
    _click(at, "Remove member")
    sent(owner, "DELETE", path)


def test_members_see_the_team_but_no_controls(owner: FakePrismApi) -> None:
    owner.routes["GET /api/workspaces"] = {"items": [workspace(status="ACTIVE")]}
    at = _open(view="team")
    assert len(at.dataframe) == 1
    assert not labels(at) & {"Save role", "Remove member", "Let back in"}
    assert f"GET {WS}/activity" not in owner.paths()


def test_a_refusal_is_shown_in_the_apis_words(owner: FakePrismApi) -> None:
    owner.routes[f"PATCH {WS}/members/{ALICE_ID}"] = problem(
        409, "last-owner", "A workspace needs at least one owner", "Make someone else an owner."
    )
    at = _open(view="team")
    at.selectbox(key=f"role-{ALICE_ID}").set_value("MEMBER").run()
    at = _click(at, "Save role")
    assert "A workspace needs at least one owner" in _html(at)


def test_untrusted_names_are_not_rendered_as_html(owner: FakePrismApi) -> None:
    owner.routes[f"GET {WS}/members"]["items"][1]["login"] = HOSTILE_TITLE
    at = _open(view="team")
    assert HOSTILE_TITLE not in _html(at) and "<img src=x" not in _html(at)


# --- Billing -------------------------------------------------------------------------------------


def test_buying_shows_the_payment_link_and_the_test_mode(owner: FakePrismApi) -> None:
    url = "https://test.checkout.dodopayments.com/session/1"
    owner.routes[f"POST {WS}/billing/checkout"] = {"url": url}
    at = _open(view="billing")
    assert "Test mode" in _html(at) and "No money moves" in _html(at)
    at = _click(at, "Choose Team")
    assert sent(owner, "POST", f"{WS}/billing/checkout") == {"plan": "team"}
    links = [e.proto.url for e in at.get("link_button")]
    assert url in links


@pytest.mark.parametrize("url", ["javascript:alert(1)", "http://pay.example/"])
def test_an_unsafe_payment_link_is_never_shown(owner: FakePrismApi, url: str) -> None:
    owner.routes[f"POST {WS}/billing/checkout"] = {"url": url}
    at = _click(_open(view="billing"), "Choose Team")
    assert url not in [e.proto.url for e in at.get("link_button")]


def test_cancelling_needs_confirmation_and_can_be_taken_back(owner: FakePrismApi) -> None:
    owner.routes[f"GET {WS}/billing"] = billing(subscription=subscription())

    def cancel(request: httpx.Request) -> httpx.Response:
        owner.routes[f"GET {WS}/billing"] = billing(
            subscription=subscription(cancel_at_period_end=True)
        )
        return httpx.Response(200, json=owner.routes[f"GET {WS}/billing"])

    owner.routes[f"POST {WS}/billing/cancel"] = cancel
    at = _open(view="billing")
    button = next(b for b in at.button if b.label == "Cancel subscription")
    assert button.disabled
    next(c for c in at.checkbox if c.label.startswith("Cancel at")).check().run()
    at = _click(at, "Cancel subscription")
    assert f"POST {WS}/billing/cancel" in owner.paths()
    assert "Keep the subscription" in labels(at) and "Ends on" in _html(at)


def test_admins_see_billing_but_cannot_spend(owner: FakePrismApi) -> None:
    admin = workspace(my_role="ADMIN", status="ACTIVE")
    owner.routes["GET /api/workspaces"] = {"items": [admin]}
    owner.routes[f"GET {WS}/billing"] = billing(subscription=subscription())
    at = _open(view="billing")
    assert not any(b.startswith(("Choose ", "Switch ", "Cancel ", "Payment")) for b in labels(at))


def test_members_see_only_their_usage(api: FakePrismApi) -> None:  # noqa: F811
    at = _open(view="billing")
    assert "4 of 10" in _html(at)
    assert f"GET {WS}/billing" not in api.paths()


def test_without_online_payment_nothing_looks_buyable(owner: FakePrismApi) -> None:
    page = billing(online_payments=False, test_mode=False)
    for plan in page["plans"]:
        plan |= {"price": None, "can_buy": False}
    owner.routes[f"GET {WS}/billing"] = page
    at = _open(view="billing")
    assert "Online payment is not available yet" in _html(at)
    assert "Price not set yet" in {t.value for t in at.text}
    assert not any(b.startswith("Choose ") for b in labels(at))


def test_overdue_payment_is_explained(owner: FakePrismApi) -> None:
    owner.routes[f"GET {WS}/billing"] = billing(
        usage=usage(payment_overdue=True, remaining=0),
        subscription=subscription(status="PAST_DUE"),
        invoices=[
            {
                "reference": "pay_1",
                "status": "FAILED",
                "amount_minor": 4900,
                "currency": "USD",
                "issued_at": "2026-12-01T00:00:00Z",
            }
        ],
    )
    page = _html(_open(view="billing"))
    assert "New reviews are paused" in page and "Payment failed" in page


def test_money_uses_each_currencys_own_unit() -> None:
    assert money(4900, "USD") == "49.00 USD"
    assert money(4900, "JPY") == "4,900 JPY"


# --- Settings, first steps, help ----------------------------------------------------------------


def test_deleting_a_workspace_needs_its_name(owner: FakePrismApi) -> None:
    owner.routes[f"DELETE {WS}"] = {"deleted_reviews": 3}
    at = _open(view="settings")
    assert next(b for b in at.button if b.label == "Delete workspace").disabled
    at.text_input(key=f"delete-name-{WORKSPACE_ID}").set_value("acme").run()
    at = _click(at, "Delete workspace")
    assert sent(owner, "DELETE", WS) == {"confirm_login": "acme"}
    assert "3 review(s) were permanently deleted" in _html(at)


def test_admins_set_how_long_reviews_are_kept(owner: FakePrismApi) -> None:
    owner.routes[f"PATCH {WS}"] = workspace()
    at = _open(view="settings")
    at.number_input[0].set_value(30).run()
    _click(at, "Save")
    assert sent(owner, "PATCH", WS) == {"retention_days": 30}


@pytest.mark.parametrize(
    ("state", "shown"),
    [
        ([], "Install the GitHub App"),
        ([workspace()], "browse pull requests"),
        ([workspace(status="ACTIVE")], "Choose a repository"),
    ],
)
def test_first_steps_follow_the_real_state(
    api: FakePrismApi,  # noqa: F811
    state: list[dict[str, Any]],
    shown: str,
) -> None:
    api.routes["GET /api/workspaces"] = {"items": state}
    at = _open(view="dashboard")
    everything = [
        *labels(at),
        *(e.proto.label for e in at.get("link_button")),
        *(c.value for c in at.caption),
    ]
    assert "Get started" in _html(at)
    assert any(shown in text for text in everything)


def test_help_does_not_invent_a_support_address(api: FakePrismApi) -> None:  # noqa: F811
    assert "No support address is set" in _html(_open(view="help"))
    api.routes["GET /api/about"]["support_email"] = "help@prism.example"
    at = _open(view="help")
    assert any("help@prism.example" in t.value for t in at.text)


def test_refunds_and_legal_pages_are_shown(owner: FakePrismApi) -> None:
    paid = {"amount_minor": 2900, "currency": "USD", "issued_at": "2026-12-01T00:00:00Z"}
    owner.routes[f"GET {WS}/billing"] = billing(
        invoices=[
            {"reference": "pay_1", "status": "REFUNDED", **paid},
            {"reference": "pay_2", "status": "PARTIAL", **paid},
        ],
        terms_url="https://prism.example/terms",
        refund_url="javascript:alert(1)",
    )
    at = _open(view="billing")
    assert list(at.dataframe[0].value["State"]) == ["Refunded", "Partly refunded"]
    links = {e.proto.label: e.proto.url for e in at.get("link_button")}
    assert links == {"Terms": "https://prism.example/terms"}
