"""The Streamlit app's typed API client (prism_ui.api_client)."""

import uuid

import httpx
import pytest
from ui_fake import COOKIE, CSRF, REPO_ID, FakePrismApi, problem

from prism_ui.api_client import ApiError, PrismApi, valid_session_cookie

BASE = "http://api.test"


def _client(fake: FakePrismApi, cookie: str | None = COOKIE) -> PrismApi:
    return PrismApi(BASE, cookie, transport=fake.transport())


def test_session_cookie_is_forwarded() -> None:
    fake = FakePrismApi()
    with _client(fake) as api:
        me = api.me()
    assert me is not None
    assert me.user.login == "octo-reviewer"
    assert fake.requests[0].headers["Cookie"] == f"prism_session={COOKIE}"


@pytest.mark.parametrize(
    "cookie",
    [
        None,
        "",
        "short",
        "has space in it 0123456789",
        "x" * 129,
        "abc;other=1_0123456789abcdef",
        "abc\r\nX-Injected: 1_0123456789",
    ],
)
def test_malformed_cookie_is_never_sent(cookie: str | None) -> None:
    fake = FakePrismApi()
    with _client(fake, cookie) as api:
        assert api.me() is None  # treated as signed out, without calling the API
        api.repositories()
    assert valid_session_cookie(cookie) is None
    assert [r for r in fake.requests if "Cookie" in r.headers] == []
    assert fake.paths() == ["GET /api/repositories"]


def test_me_is_none_when_session_ended() -> None:
    fake = FakePrismApi()
    fake.routes["GET /api/me"] = problem(401, "not-authenticated", "Sign in required")
    with _client(fake) as api:
        assert api.me() is None


def test_me_raises_on_other_errors() -> None:
    fake = FakePrismApi()
    fake.routes["GET /api/me"] = problem(503, "auth-not-configured", "Not configured")
    with _client(fake) as api, pytest.raises(ApiError) as info:
        api.me()
    assert info.value.slug == "auth-not-configured"


def test_problem_details_are_parsed_and_capped() -> None:
    fake = FakePrismApi()
    fake.routes[f"GET /api/repositories/{REPO_ID}/pulls"] = problem(
        503, "github-rate-limited", "T" * 500, "D" * 900
    )
    with _client(fake) as api, pytest.raises(ApiError) as info:
        api.pulls(uuid.UUID(REPO_ID))
    error = info.value
    assert error.status == 503
    assert error.slug == "github-rate-limited"
    assert len(error.title) == 200
    assert error.detail is not None
    assert len(error.detail) == 300


def test_non_problem_error_body() -> None:
    fake = FakePrismApi()
    fake.routes["GET /api/repositories"] = httpx.Response(500, text="<html>oops</html>")
    with _client(fake) as api, pytest.raises(ApiError) as info:
        api.repositories()
    assert info.value.slug == "http-error"
    assert info.value.title == "Request failed (HTTP 500)"


def test_unexpected_response_shape_is_rejected() -> None:
    fake = FakePrismApi()
    fake.routes["GET /api/repositories"] = {"items": [{"id": 1}]}
    with _client(fake) as api, pytest.raises(ApiError) as info:
        api.repositories()
    assert info.value.slug == "bad-response"


def test_unreachable_api() -> None:
    def refuse(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused", request=request)

    with PrismApi(BASE, COOKIE, transport=httpx.MockTransport(refuse)) as api:
        with pytest.raises(ApiError) as info:
            api.repositories()
    assert info.value.slug == "api-unreachable"


def test_redirects_are_not_followed() -> None:
    fake = FakePrismApi()
    fake.routes["GET /api/repositories"] = httpx.Response(
        302, headers={"Location": "https://evil.example/steal"}
    )
    with _client(fake) as api, pytest.raises(ApiError):
        api.repositories()
    assert [str(r.url.host) for r in fake.requests] == ["api.test"]


def test_refresh_flag_is_sent() -> None:
    fake = FakePrismApi()
    with _client(fake) as api:
        api.installations(refresh=True)
        api.repositories()
    assert fake.requests[0].url.params["refresh"] == "true"
    assert fake.requests[1].url.params["refresh"] == "false"


def test_logout_sends_csrf_token() -> None:
    fake = FakePrismApi()
    with _client(fake) as api:
        api.logout(CSRF)
    request = fake.requests[0]
    assert (request.method, request.url.path) == ("POST", "/api/auth/logout")
    assert request.headers["X-CSRF-Token"] == CSRF


def test_logout_treats_401_as_done_but_raises_on_403() -> None:
    fake = FakePrismApi()
    fake.routes["POST /api/auth/logout"] = problem(401, "not-authenticated", "Sign in required")
    with _client(fake) as api:
        api.logout(CSRF)
    fake.routes["POST /api/auth/logout"] = problem(403, "csrf-failed", "CSRF check failed")
    with _client(fake) as api, pytest.raises(ApiError) as info:
        api.logout("wrong")
    assert info.value.status == 403


def test_pull_number_is_an_integer_in_the_path() -> None:
    fake = FakePrismApi()
    with _client(fake) as api:
        detail = api.pull(uuid.UUID(REPO_ID), 42)
    assert detail.number == 42
    assert fake.requests[0].url.path == f"/api/repositories/{REPO_ID}/pulls/42"
