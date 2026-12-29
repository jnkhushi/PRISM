"""The Streamlit views, run headless with Streamlit's AppTest against a fake PRISM API."""

import json
from collections.abc import Iterator
from pathlib import Path

import httpx
import pytest
from streamlit.testing.v1 import AppTest
from ui_fake import (
    COOKIE,
    CSRF,
    HOSTILE_TITLE,
    REPO_ID,
    FakePrismApi,
    automatic_reviews,
    installations,
    problem,
    pull_detail,
    pull_file,
    repositories,
)

import prism_ui.session as ui_session

APP = Path(__file__).resolve().parents[1] / "src" / "prism_ui" / "app.py"


@pytest.fixture
def fake(monkeypatch: pytest.MonkeyPatch) -> Iterator[FakePrismApi]:
    api = FakePrismApi()
    monkeypatch.setattr(ui_session, "transport_override", api.transport())
    monkeypatch.setattr(ui_session, "read_session_cookie", lambda: COOKIE)
    yield api


def _run(**params: str) -> AppTest:
    at = AppTest.from_file(str(APP), default_timeout=30)
    for key, value in params.items():
        at.query_params[key] = value
    at.run()
    assert not at.exception, [e.value for e in at.exception]
    return at


def _html(at: AppTest) -> str:
    """Visible HTML only: the injected <style> block is left out."""
    bodies = (element.proto.body for element in at.get("html"))
    return "\n".join(body for body in bodies if not body.startswith("<style>"))


def _texts(at: AppTest) -> list[str]:
    return [element.value for element in at.text]


def _links(at: AppTest) -> dict[str, str]:
    return {element.proto.label: element.proto.url for element in at.get("link_button")}


# --- Signed out ----------------------------------------------------------------------------------


def test_landing_when_signed_out(monkeypatch: pytest.MonkeyPatch, fake: FakePrismApi) -> None:
    monkeypatch.setattr(ui_session, "read_session_cookie", lambda: None)
    at = _run()
    html = _html(at)
    assert "Models propose." in html
    assert "Code verifies." in html
    assert _links(at) == {
        "Start review: sign in with GitHub": "http://127.0.0.1:8000/api/auth/github/login"
    }
    assert fake.requests == []  # no cookie: the API is not even asked


def test_landing_when_session_expired(fake: FakePrismApi) -> None:
    fake.routes["GET /api/me"] = problem(401, "not-authenticated", "Sign in required")
    at = _run()
    assert "Start review: sign in with GitHub" in _links(at)


@pytest.mark.parametrize(
    ("code", "message"),
    [
        ("denied", "Sign-in was cancelled on GitHub."),
        ("not_configured", "Sign-in is not configured on this PRISM server."),
        ("<img src=x onerror=alert(1)>", "Something went wrong during sign-in. Please try again."),
    ],
)
def test_login_errors_show_fixed_messages(
    monkeypatch: pytest.MonkeyPatch, fake: FakePrismApi, code: str, message: str
) -> None:
    monkeypatch.setattr(ui_session, "read_session_cookie", lambda: None)
    at = _run(login_error=code)
    html = _html(at)
    assert message in html
    assert "onerror" not in html  # the code itself is never echoed


def test_api_unreachable_is_shown(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused", request=request)

    monkeypatch.setattr(ui_session, "transport_override", httpx.MockTransport(refuse))
    monkeypatch.setattr(ui_session, "read_session_cookie", lambda: COOKIE)
    at = _run()
    assert "PRISM API is not reachable" in _html(at)


# --- Repositories --------------------------------------------------------------------------------


def test_repositories_view(fake: FakePrismApi) -> None:
    at = _run()
    html = _html(at)
    assert "@octo-reviewer" in _texts(at)
    assert "Repositories" in html
    assert "just now" in html
    table = at.dataframe[0].value
    assert list(table["Repository"]) == ["acme/payments-api"]
    assert list(table["Your access"]) == ["write"]
    assert list(table["LLM review"]) == ["Not enabled"]
    assert fake.paths() == ["GET /api/me", "GET /api/installations", "GET /api/repositories"]


def test_unchecked_access_is_unavailable_not_zero(fake: FakePrismApi) -> None:
    fake.routes["GET /api/installations"] = installations(checked=False)
    html = _html(_run())
    assert "Unavailable: not checked yet" in html


def test_no_repositories_offers_install_link(fake: FakePrismApi) -> None:
    fake.routes["GET /api/repositories"] = repositories(empty=True)
    at = _run()
    assert "No repositories yet" in _html(at)
    assert _links(at)["Install the GitHub App"].startswith("https://github.com/")


def test_install_link_outside_github_is_not_shown(fake: FakePrismApi) -> None:
    body = installations()
    body["install_url"] = "https://evil.example/install"
    fake.routes["GET /api/installations"] = body
    fake.routes["GET /api/repositories"] = repositories(empty=True)
    assert "Install the GitHub App" not in _links(_run())


def test_refresh_button_forces_a_github_check(fake: FakePrismApi) -> None:
    at = _run()
    next(b for b in at.button if b.label == "Refresh from GitHub").click().run()
    refreshes = [
        r.url.params.get("refresh") for r in fake.requests if r.url.path == "/api/installations"
    ]
    assert refreshes == ["false", "true"]


def test_rate_limit_is_explained(fake: FakePrismApi) -> None:
    fake.routes["GET /api/installations"] = problem(
        503, "github-rate-limited", "GitHub rate limit", "Try again after 12:00 UTC."
    )
    html = _html(_run())
    assert "GitHub rate limit reached" in html
    assert "Try again after 12:00 UTC." in html


def test_reauth_required_offers_sign_in(fake: FakePrismApi) -> None:
    fake.routes["GET /api/installations"] = problem(401, "reauth-required", "Sign in again")
    at = _run()
    assert "Please sign in again" in _html(at)
    assert "Sign in with GitHub" in _links(at)


# --- Pull requests -------------------------------------------------------------------------------


def test_pull_list_shows_hostile_title_as_plain_data(fake: FakePrismApi) -> None:
    at = _run(repo=REPO_ID)
    table = at.dataframe[0].value
    assert list(table["#"]) == [42, 43]
    assert HOSTILE_TITLE in list(table["Title"])
    assert "onerror" not in _html(at)  # never in raw HTML
    assert [c.value for c in at.code] == ["acme/payments-api"]


@pytest.mark.parametrize(
    "params",
    [
        {"repo": "not-a-uuid"},
        {"repo": REPO_ID, "pr": "0"},
        {"repo": REPO_ID, "pr": "-1"},
        {"repo": REPO_ID, "pr": "1e3"},
        {"repo": REPO_ID, "pr": "99999999999"},
        {"repo": REPO_ID, "pr": "../../me"},
    ],
)
def test_bad_links_are_rejected_without_api_calls(
    fake: FakePrismApi, params: dict[str, str]
) -> None:
    at = _run(**params)
    assert "This link is not valid" in _html(at)
    assert fake.paths() == ["GET /api/me"]


def test_unknown_repository_is_not_found(fake: FakePrismApi) -> None:
    at = _run(repo="01a24fe6-0000-7000-8000-000000000000")
    assert "It does not exist, or you do not have access to it." in _html(at)


# --- Pull request detail -------------------------------------------------------------------------


def test_pull_detail(fake: FakePrismApi) -> None:
    at = _run(repo=REPO_ID, pr="42")
    html = _html(at)
    assert "Validate refund amounts" in _texts(at)
    assert "feature → main" in _texts(at)
    assert "In scope: Python changes" in html
    assert "Coverage-limited" not in html
    assert "Over the size limit" not in html
    assert "Not reviewed" in html
    assert _links(at) == {"Open on GitHub": "https://github.com/acme/payments-api/pull/42"}
    files = at.dataframe[0].value
    assert list(files["File"]) == ["pay/refunds.py", "README.md", "old.py"]


def test_pull_detail_never_shows_a_verdict(fake: FakePrismApi) -> None:
    """Phase 1 has no scanning: nothing may suggest the PR was checked or is safe."""
    html = _html(_run(repo=REPO_ID, pr="42")).lower()
    for word in ("secure", "no findings", "passed", "clean", "safe"):
        assert word not in html


def test_hostile_title_and_branch_are_plain_text(fake: FakePrismApi) -> None:
    detail = pull_detail(43, title=HOSTILE_TITLE)
    detail["head_ref"] = "www.evil.example/login"
    fake.routes[f"GET /api/repositories/{REPO_ID}/pulls/43"] = detail
    at = _run(repo=REPO_ID, pr="43")
    assert HOSTILE_TITLE in _texts(at)
    assert "www.evil.example/login → main" in _texts(at)
    html = _html(at)
    assert "onerror" not in html
    assert "evil.example" not in html
    # Captions render Markdown, so only PRISM's own fixed sentence may appear in one.
    assert at.markdown.len == 0
    assert [c.split(" ", 2)[:2] for c in at.caption.values] == [["PRISM", "reads"]]


def test_too_large_and_incomplete_pull_is_flagged(fake: FakePrismApi) -> None:
    files = [pull_file(f"pkg/m{i}.py") for i in range(40)]
    fake.routes[f"GET /api/repositories/{REPO_ID}/pulls/42"] = pull_detail(
        changed_files=80, files=files, too_large=True
    )
    html = _html(_run(repo=REPO_ID, pr="42"))
    assert "Too large: refused or scanners-only" in html
    assert "Coverage-limited: not every changed file was returned" in html
    assert "Over the size limit" in html
    assert "80 changed files (limit 50)." in html
    assert "Not covered <b>40</b>" in html
    assert "GitHub returned 40 of 80 changed files." in html


def test_files_without_diff_are_counted(fake: FakePrismApi) -> None:
    files = [pull_file("a.py"), pull_file("big.bin", patch=False)]
    fake.routes[f"GET /api/repositories/{REPO_ID}/pulls/42"] = pull_detail(
        changed_files=2, files=files
    )
    assert "1 files without a diff from GitHub" in _html(_run(repo=REPO_ID, pr="42"))


def test_non_github_pull_url_gets_no_link(fake: FakePrismApi) -> None:
    fake.routes[f"GET /api/repositories/{REPO_ID}/pulls/42"] = pull_detail(
        html_url="javascript:alert(1)"
    )
    assert "Open on GitHub" not in _links(_run(repo=REPO_ID, pr="42"))


# --- Sign out ------------------------------------------------------------------------------------


def test_sign_out_calls_the_api_with_csrf(fake: FakePrismApi) -> None:
    def end_session(request: httpx.Request) -> httpx.Response:
        fake.routes["GET /api/me"] = problem(401, "not-authenticated", "Sign in required")
        return httpx.Response(204)

    fake.routes["POST /api/auth/logout"] = end_session
    at = _run()
    next(b for b in at.button if b.label == "Sign out").click().run()
    logout = [r for r in fake.requests if r.url.path == "/api/auth/logout"]
    assert len(logout) == 1
    assert logout[0].headers["X-CSRF-Token"] == CSRF
    assert "Start review: sign in with GitHub" in _links(at)


def test_failed_sign_out_is_reported(fake: FakePrismApi) -> None:
    fake.routes["POST /api/auth/logout"] = problem(403, "csrf-failed", "CSRF check failed")
    at = _run()
    next(b for b in at.button if b.label == "Sign out").click().run()
    assert "CSRF check failed" in _html(at)


# --- Rows and filters --------------------------------------------------------------------------


def test_repository_row_opens_its_pull_requests(fake: FakePrismApi) -> None:
    at = _run()
    next(b for b in at.button if b.label == "Open repository 1").click().run()
    assert at.query_params["repo"] == REPO_ID
    assert "Open pull requests" in _html(at)


def test_pull_request_search_filters_rows_only(fake: FakePrismApi) -> None:
    at = _run(repo=REPO_ID)
    assert HOSTILE_TITLE in _texts(at)
    at.text_input[0].set_value("no such title").run()
    assert HOSTILE_TITLE not in _texts(at)
    assert "No matches" in _html(at)
    assert list(at.dataframe[0].value["#"]) == [42, 43]  # the full table is unchanged


def test_open_row_buttons_are_named_by_number_only(fake: FakePrismApi) -> None:
    """Button labels render Markdown, so a row's button never carries repository text."""
    labels = [b.label for b in _run(repo=REPO_ID).button if b.label.startswith("Open ")]
    assert labels == ["Open pull request 1", "Open pull request 2"]


# --- Automatic reviews ---------------------------------------------------------------------------

AUTOMATIC = f"/api/repositories/{REPO_ID}/automatic-reviews"


def test_an_admin_switches_automatic_reviews_on(fake: FakePrismApi) -> None:
    fake.routes[f"GET {AUTOMATIC}"] = automatic_reviews(can_change=True)
    fake.routes[f"PUT {AUTOMATIC}"] = automatic_reviews(can_change=True, enabled=True)
    at = _run(repo=REPO_ID)
    button = at.button(key="automatic")
    assert button.label == "Switch on"
    button.click().run()
    (request,) = [r for r in fake.requests if r.method == "PUT"]
    assert json.loads(request.content) == {"enabled": True}
    assert request.headers["X-CSRF-Token"] == CSRF


def test_members_see_why_a_change_was_not_reviewed(fake: FakePrismApi) -> None:
    fake.routes[f"GET {AUTOMATIC}"] = automatic_reviews(
        enabled=True,
        skipped=[
            {"pr_number": 42, "reason": "plan-limit", "at": "2026-12-01T00:00:00Z"},
            {"pr_number": 43, "reason": "something-new", "at": "2026-12-01T00:00:00Z"},
        ],
    )
    at = _run(repo=REPO_ID)
    assert not [b for b in at.button if b.key == "automatic"]
    reasons = list(at.dataframe[-1].value["Reason"])
    assert reasons == ["The plan's reviews are used up", "Unknown"]


def test_the_setting_shows_without_open_pull_requests(fake: FakePrismApi) -> None:
    fake.routes[f"GET /api/repositories/{REPO_ID}/pulls"]["items"] = []
    assert "Automatic reviews" in _html(_run(repo=REPO_ID))


def test_the_list_survives_a_failing_setting(fake: FakePrismApi) -> None:
    fake.routes[f"GET {AUTOMATIC}"] = httpx.Response(503)
    at = _run(repo=REPO_ID)
    assert "Validate refund amounts" in _texts(at)
    assert "Automatic reviews could not be loaded" in _html(at)
