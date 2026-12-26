"""Landing page, later-phase pages, verdict mapping, demo mode and deployment settings."""

from collections.abc import Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest
import streamlit as st
from streamlit.runtime.state.query_params import QueryParams
from streamlit.testing.v1 import AppTest
from ui_fake import COOKIE, REPO_ID, FakePrismApi, pull_detail

import prism_ui.session as ui_session
from prism.api.schemas import (
    InstallationsResponse,
    MeResponse,
    PullDetailOut,
    PullsResponse,
    RepositoriesResponse,
)
from prism.review.pipeline import TITLES
from prism_ui import components, demo
from prism_ui.guidance import GUIDANCE, category_label
from prism_ui.settings import UISettings, config_problem, get_ui_settings
from prism_ui.verdicts import DISPLAY_ORDER, VERDICTS, present

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "src" / "prism_ui" / "app.py"
CSS = (ROOT / "src" / "prism_ui" / "static" / "styles.css").read_text(encoding="utf-8")


@pytest.fixture(autouse=True)
def fresh_settings() -> Iterator[None]:
    get_ui_settings.cache_clear()
    yield
    get_ui_settings.cache_clear()


@pytest.fixture
def fake(monkeypatch: pytest.MonkeyPatch) -> FakePrismApi:
    api = FakePrismApi()
    monkeypatch.setattr(ui_session, "transport_override", api.transport())
    monkeypatch.setattr(ui_session, "read_session_cookie", lambda: COOKIE)
    return api


def _run(**params: str) -> AppTest:
    at = AppTest.from_file(str(APP), default_timeout=30)
    for key, value in params.items():
        at.query_params[key] = value
    at.run()
    assert not at.exception, [e.value for e in at.exception]
    return at


def _html(at: AppTest) -> str:
    bodies = (element.proto.body for element in at.get("html"))
    return "\n".join(body for body in bodies if not body.startswith("<style>"))


# --- Verdict presentation mapping ------------------------------------------------------------


def test_engine_statuses_map_to_display_verdicts() -> None:
    assert {status: VERDICTS[status].label for status in VERDICTS} == {
        "VERIFIED": "CONFIRMED",
        "NEEDS_HUMAN_REVIEW": "NEEDS_REVIEW",
        "REJECTED": "REJECTED",
        "UNCERTAIN": "INCONCLUSIVE",
    }
    assert set(DISPLAY_ORDER) == set(VERDICTS)


def test_each_verdict_has_distinct_icon_and_colour_token() -> None:
    styles = list(VERDICTS.values())
    assert len({s.icon for s in styles}) == 4
    assert len({s.css for s in styles}) == 4
    for style in styles:
        assert f"--prism-verdict-{style.css}:" in CSS
        assert f".prism-verdict-{style.css}" in CSS


@pytest.mark.parametrize("status", ["CONFIRMED", "verified", "", "SAFE", "<b>x</b>"])
def test_unknown_status_is_inconclusive_never_confirmed(status: str) -> None:
    style, note = present(status)
    assert style.label == "INCONCLUSIVE"
    assert note is not None


def test_verdict_badge_escapes_unknown_status() -> None:
    html = components.verdict_badge_html("<img src=x onerror=alert(1)>")
    assert "<img" not in html
    assert "INCONCLUSIVE" in html


def test_pipeline_states_all_have_text_labels() -> None:
    assert set(components.STAGE_ICONS) == set(components.STAGE_LABELS)
    assert components.REVIEW_STAGES == (
        "Intake",
        "Manifest",
        "Scanners",
        "Evidence check",
        "Deduplication",
        "Verdicts",
        "Report",
    )


# --- Deployment settings ---------------------------------------------------------------------


def _settings(**values: Any) -> UISettings:
    return UISettings(_env_file=None, **values)  # type: ignore[call-arg]


def test_development_allows_local_api() -> None:
    assert config_problem(_settings()) is None


@pytest.mark.parametrize(
    ("api_url", "public_url", "expected"),
    [
        ("http://127.0.0.1:8000", "https://prism.example.com", "PRISM_UI_API_URL"),
        ("https://localhost:8000", "https://prism.example.com", "points at this machine"),
        ("https://prism.example.com", "http://prism.example.com", "PRISM_UI_PUBLIC_API_URL"),
        ("https://[::1]:8000", "https://prism.example.com", "points at this machine"),
    ],
)
def test_production_refuses_local_or_plain_http_api(
    api_url: str, public_url: str, expected: str
) -> None:
    problem = config_problem(
        _settings(environment="production", api_url=api_url, public_api_url=public_url)
    )
    assert problem is not None
    assert expected in problem


def test_production_with_https_api_is_accepted() -> None:
    settings = _settings(
        environment="production",
        api_url="https://api.prism.example.com",
        public_api_url="https://prism.example.com",
    )
    assert config_problem(settings) is None


def test_production_demo_needs_no_api() -> None:
    assert config_problem(_settings(environment="production", demo_mode=True)) is None


@pytest.mark.parametrize("environment", ["development", "production"])
def test_remote_page_with_local_api_is_refused(environment: str) -> None:
    # An unconfigured public deploy must not hand visitors a link to 127.0.0.1.
    problem = config_problem(_settings(environment=environment), "prism.streamlit.app")
    assert problem is not None
    assert "no API configured" in problem


@pytest.mark.parametrize("host", ["localhost", "127.0.0.1", None])
def test_local_page_with_local_api_is_allowed(host: str | None) -> None:
    assert config_problem(_settings(), host) is None


def test_remote_page_in_demo_mode_is_allowed() -> None:
    assert config_problem(_settings(demo_mode=True), "prism.streamlit.app") is None


def test_misconfigured_production_shows_error_and_calls_nothing(
    monkeypatch: pytest.MonkeyPatch, fake: FakePrismApi
) -> None:
    monkeypatch.setenv("PRISM_UI_ENVIRONMENT", "production")
    html = _html(_run())
    assert "PRISM is not configured for this deployment" in html
    assert fake.requests == []


def test_streamlit_secrets_are_used_when_env_is_unset(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("PRISM_UI_DEMO_MODE", raising=False)
    monkeypatch.setenv("PRISM_UI_ENVIRONMENT", "development")
    monkeypatch.setattr(
        st,
        "secrets",
        {"PRISM_UI_DEMO_MODE": "true", "PRISM_UI_ENVIRONMENT": "production", "other": "x"},
    )
    settings = get_ui_settings()
    assert settings.demo_mode is True
    assert settings.environment == "development"  # the environment variable wins


# --- Signed-out landing ---------------------------------------------------------------------


def test_landing_explains_product_workflow_and_limits(
    monkeypatch: pytest.MonkeyPatch, fake: FakePrismApi
) -> None:
    monkeypatch.setattr(ui_session, "read_session_cookie", lambda: None)
    html = _html(_run())
    assert "Models propose." in html and "Code verifies." in html
    for step in ("Intake", "Manifest", "Verify", "Verdict"):
        assert f"<strong>{step}</strong>" in html
    assert "What PRISM does not claim" in html
    assert "Zero findings is not a statement that the code is secure." in html
    for label in ("CONFIRMED", "NEEDS_REVIEW", "INCONCLUSIVE", "REJECTED"):
        assert label in html
    assert "needs a PRISM server with a registered GitHub App" in html
    assert "No AI model runs today." in html
    assert "Not built yet: AI investigation and dependency scanning." in html
    assert "DEMO DATA" not in html


# --- Review pages before any review has run ---------------------------------------------------


@pytest.fixture
def no_audits(fake: FakePrismApi) -> FakePrismApi:
    fake.routes["GET /api/audits"] = {"items": []}
    return fake


def test_nav_is_shown_when_signed_in(fake: FakePrismApi) -> None:
    labels = [b.label for b in _run().button]
    for label in (
        "Repositories",
        "Sample PR",
        "Dashboard",
        "Review progress",
        "Findings",
        "Evaluation",
    ):
        assert label in labels


def test_guidance_covers_every_category_the_engine_titles() -> None:
    assert set(GUIDANCE) == set(TITLES)
    assert category_label("<script>") == "Other"  # unknown engine text is never echoed


def test_unknown_severity_lights_no_bar_and_is_escaped() -> None:
    html = components.severity_html("<b>odd</b>")
    assert "is-on" not in html and "<b>" not in html


@pytest.mark.parametrize("view", ["dashboard", "review", "findings", "export"])
def test_review_pages_without_reviews_are_honest(no_audits: FakePrismApi, view: str) -> None:
    at = _run(view=view)
    html = _html(at)
    lowered = html.lower()
    for word in ("secure", "passed", "clean result", "100%", "precision:"):
        assert word not in lowered.replace("not a statement that the code is secure", "")
    assert "No review has run yet" in html
    assert "Open the sample pull request" in [b.label for b in at.button]
    # Only the user and the review list were asked for: nothing was started or invented.
    expected = {"GET /api/me", "GET /api/audits"}
    if view == "dashboard":  # the first-steps checklist shows what is really done
        expected |= {"GET /api/installations", "GET /api/workspaces"}
    assert set(no_audits.paths()) == expected


def test_evaluation_states_its_limits_and_calls_no_api(fake: FakePrismApi) -> None:
    html = _html(_run(view="evaluation"))
    assert "written by PRISM" in html and "do not predict accuracy" in html
    assert "1 of 5" in html and "Known weak spots" in html  # the bad result is on the page too
    assert fake.paths() == ["GET /api/me"]


def test_dashboard_shows_unavailable_not_zero(no_audits: FakePrismApi) -> None:
    at = _run(view="dashboard")
    html = _html(at)
    assert "Unavailable:<br>no review has run yet" in html
    assert html.count("<b>—</b>") == 4  # no verdict shows a number, not even 0
    assert "<b>0</b>" not in html
    assert "prism-spec is-dark" in html
    status = list(at.dataframe[-1].value["Status"])
    assert status[-1] == "Not integrated (planned)"  # OSV-Scanner is not claimed


def test_review_progress_without_reviews_runs_no_stage(no_audits: FakePrismApi) -> None:
    html = _html(_run(view="review"))
    assert "prism-pipeline" not in html
    assert "No review has run yet" in html


def test_unknown_view_is_rejected(fake: FakePrismApi) -> None:
    assert "This link is not valid" in _html(_run(view="admin"))


def test_too_large_pull_request_cannot_be_started(fake: FakePrismApi) -> None:
    fake.routes[f"GET /api/repositories/{REPO_ID}/pulls/42"] = pull_detail(too_large=True)
    at = _run(repo=REPO_ID, pr="42")
    assert "Start review" not in [b.label for b in at.button]
    assert any(c.value.startswith("Too large to review.") for c in at.caption)


def test_fictional_demo_pull_request_cannot_be_started(demo_mode: None) -> None:
    at = _run()
    next(b for b in at.button if b.label.startswith("Start review")).click().run()
    next(b for b in at.button if b.label == "Open repository 2").click().run()
    next(b for b in at.button if b.label == "Open pull request 1").click().run()
    button = next(b for b in at.button if b.label == "Start review")
    assert button.disabled and "fictional" in (button.help or "")
    assert "This pull request is fictional" in _html(at)


# --- Demo mode -------------------------------------------------------------------------------


@pytest.fixture
def demo_mode(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    def no_network(request: httpx.Request) -> httpx.Response:
        raise AssertionError(f"demo mode made a network call: {request.url}")

    monkeypatch.setenv("PRISM_UI_DEMO_MODE", "true")
    monkeypatch.setenv("PRISM_UI_ENVIRONMENT", "production")
    monkeypatch.setattr(ui_session, "transport_override", httpx.MockTransport(no_network))
    yield


def test_demo_landing_has_banner_and_demo_cta(demo_mode: None) -> None:
    at = _run()
    html = _html(at)
    assert "DEMO DATA" in html
    assert at.get("link_button") == [] or all(
        "github" not in e.proto.url for e in at.get("link_button")
    )
    assert "Start review: explore the demo" in [b.label for b in at.button]


def test_demo_session_shows_labelled_fictional_data(demo_mode: None) -> None:
    at = _run()
    next(b for b in at.button if b.label == "Start review: explore the demo").click().run()
    assert not at.exception
    assert "DEMO DATA" in _html(at)
    repos = list(at.dataframe[0].value["Repository"])
    assert repos and all(name.startswith("example-org/") for name in repos)
    assert "@demo-viewer" in [t.value for t in at.text]
    assert "Refresh from GitHub" not in [b.label for b in at.button]


def test_demo_banner_is_on_every_page(demo_mode: None) -> None:
    at = _run()
    next(b for b in at.button if b.label == "Start review: explore the demo").click().run()
    for params in (
        {"view": "dashboard"},
        {"view": "findings"},
        {"repo": "00000000-0000-7000-8000-00000000d101"},
        {"repo": "00000000-0000-7000-8000-00000000d101", "pr": "112"},
    ):
        at.query_params.clear()
        for key, value in params.items():
            at.query_params[key] = value
        at.run()
        assert not at.exception
        assert "DEMO DATA" in _html(at), params


def test_demo_pull_detail_has_no_github_link(demo_mode: None) -> None:
    at = _run()
    next(b for b in at.button if b.label == "Start review: explore the demo").click().run()
    at.query_params["repo"] = "00000000-0000-7000-8000-00000000d101"
    at.query_params["pr"] = "112"
    at.run()
    html = _html(at)
    assert "Too large: refused or scanners-only" in html
    assert "Coverage-limited" in html  # 60 of 86 files returned
    assert all(e.proto.label != "Open on GitHub" for e in at.get("link_button"))


def test_demo_copy_does_not_imply_a_github_connection(demo_mode: None) -> None:
    at = _run()
    next(b for b in at.button if b.label == "Start review: explore the demo").click().run()
    pages = [_html(at)]
    at.query_params["repo"] = "00000000-0000-7000-8000-00000000d101"
    at.query_params["pr"] = "118"
    at.run()
    assert not at.exception
    pages.append(_html(at))
    for html in pages:
        assert "GitHub says you have access" not in html
        assert "Re-checked with GitHub" not in html
        assert "line counts from GitHub" not in html
    assert "Fictional demo repositories" in pages[0]
    assert "Fictional demo files" in pages[1]


def test_demo_sign_out_returns_to_landing(demo_mode: None) -> None:
    at = _run()
    next(b for b in at.button if b.label == "Start review: explore the demo").click().run()
    next(b for b in at.button if b.label == "Sign out").click().run()
    assert "Start review: explore the demo" in [b.label for b in at.button]


def test_demo_fixtures_match_api_schemas() -> None:
    with httpx.Client(transport=demo.transport(), base_url=demo.DEMO_API_URL) as client:
        MeResponse.model_validate(client.get("/api/me").json())
        InstallationsResponse.model_validate(client.get("/api/installations").json())
        repos = RepositoriesResponse.model_validate(client.get("/api/repositories").json())
        for repo in repos.items:
            pulls = PullsResponse.model_validate(
                client.get(f"/api/repositories/{repo.id}/pulls").json()
            )
            for pull in pulls.items:
                detail = PullDetailOut.model_validate(
                    client.get(f"/api/repositories/{repo.id}/pulls/{pull.number}").json()
                )
                assert detail.full_name.startswith("example-org/")
        assert client.get("/api/repositories/other/pulls").status_code == 404
        assert client.post("/api/auth/logout").status_code == 204


def test_demo_contains_no_findings_or_metrics() -> None:
    source = (ROOT / "src" / "prism_ui" / "demo.py").read_text(encoding="utf-8")
    for word in ('finding"', "severity", "precision", "recall", "VERIFIED"):
        assert word not in source


def test_logo_leads_to_the_landing_page_and_back(fake: FakePrismApi) -> None:
    for view in ("dashboard", "repositories", "team", "billing", "settings", "help"):
        at = _run(view=view)
        at.button(key="nav-home").click().run()
        assert not at.exception
        assert "home" in at.query_params["view"]
        labels = [b.label for b in at.button]
        assert "Open the dashboard" in labels and "Sign out" not in labels
    next(b for b in at.button if b.label == "Open the dashboard").click().run()
    assert "dashboard" in at.query_params["view"]
    assert "Sign out" in [b.label for b in at.button]


def test_each_page_change_is_one_step_in_the_browser_history(
    fake: FakePrismApi, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Back must return to the previous page, not to an address set on the way."""
    at = _run(view="dashboard")
    sent: list[dict[str, Any]] = []
    send = QueryParams._send_query_param_msg

    def record(params: QueryParams) -> None:
        sent.append(dict(params._query_params))
        send(params)

    monkeypatch.setattr(QueryParams, "_send_query_param_msg", record)
    next(b for b in at.button if b.label == "Team").click().run()
    assert sent == [{"view": "team"}]
    next(b for b in at.button if b.label == "Team").click().run()  # already there
    assert len(sent) == 1
    at.button(key="nav-home").click().run()
    assert sent[1:] == [{"view": "home"}]
