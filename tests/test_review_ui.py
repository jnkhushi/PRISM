"""Review pages end to end: the public demo runs the real engine; API states render honestly."""

import html
import json
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest
from streamlit.testing.v1 import AppTest
from ui_fake import CSRF, REPO_ID, FakePrismApi, problem

import prism_ui.session as ui_session
from prism.api.schemas import AuditOut, AuditsResponse, FindingsResponse, FixturesResponse
from prism.review import demo_backend, present
from prism.review.pipeline import run_review
from prism.review.scanners import RecordedScannerRunner
from prism.review.source import load_fixture
from prism_ui import review_views
from prism_ui.settings import get_ui_settings

APP = Path(__file__).resolve().parents[1] / "src" / "prism_ui" / "app.py"
SECRET = "Zq7Lp2Vx9KtR4mWc8YhB3nJd6FsG1aQe"


@pytest.fixture(autouse=True)
def fresh_settings() -> Iterator[None]:
    get_ui_settings.cache_clear()
    yield
    get_ui_settings.cache_clear()


def _html(at: AppTest) -> str:
    return "\n".join(e.proto.body for e in at.get("html") if not e.proto.body.startswith("<style>"))


def _visible_text(at: AppTest) -> str:
    parts = [t.value for t in at.text] + [c.value for c in at.code] + [_html(at)]
    return "\n".join(parts)


def _click(at: AppTest, label: str) -> AppTest:
    next(b for b in at.button if b.label == label).click().run()
    assert not at.exception, [e.value for e in at.exception]
    return at


# --- Demo backend (in-process API used on Community Cloud) --------------------------------------


def _demo_client(store: dict[str, dict[str, Any]]) -> httpx.Client:
    return httpx.Client(
        transport=httpx.MockTransport(
            lambda r: demo_backend.handle(r, store) or httpx.Response(599)
        ),
        base_url="http://demo.invalid",
    )


def test_demo_backend_speaks_the_api_schemas() -> None:
    store: dict[str, dict[str, Any]] = {}
    with _demo_client(store) as client:
        FixturesResponse.model_validate(client.get("/api/fixtures").json())
        created = client.post("/api/audits", json={"fixture_id": "sample-pr-1"})
        assert created.status_code == 202
        audit = AuditOut.model_validate(created.json())
        detail = AuditOut.model_validate(client.get(f"/api/audits/{audit.id}").json())
        assert detail.status == "COMPLETED" and detail.scanner_mode == "RECORDED"
        assert [e.stage for e in detail.events][-1] == "REPORTING"
        findings = FindingsResponse.model_validate(
            client.get(f"/api/audits/{audit.id}/findings").json()
        )
        assert len(findings.items) == sum(detail.counts.values()) > 0
        AuditsResponse.model_validate(client.get("/api/audits").json())
        md = client.get(f"/api/audits/{audit.id}/report.md")
        assert md.headers["content-type"].startswith("text/markdown")
        assert SECRET not in md.text + client.get(f"/api/audits/{audit.id}/report.json").text


@pytest.mark.parametrize(
    ("method", "path", "body", "status"),
    [
        ("GET", f"/api/audits/{uuid.uuid4()}", None, 404),
        ("GET", "/api/fixtures/unknown", None, 404),
        ("POST", "/api/audits", {"fixture_id": "unknown"}, 404),
        ("POST", "/api/audits", {"nope": 1}, 422),
    ],
)
def test_demo_backend_refuses_bad_requests(
    method: str, path: str, body: dict[str, Any] | None, status: int
) -> None:
    with _demo_client({}) as client:
        assert client.request(method, path, json=body).status_code == status


def test_demo_reviews_are_per_visitor_and_bounded() -> None:
    mine: dict[str, dict[str, Any]] = {}
    theirs: dict[str, dict[str, Any]] = {}
    with _demo_client(mine) as client:
        audit_id = client.post("/api/audits", json={"fixture_id": "sample-pr-1"}).json()["id"]
    with _demo_client(theirs) as client:
        assert client.get(f"/api/audits/{audit_id}").status_code == 404
        assert client.get("/api/audits").json()["items"] == []
    with _demo_client(mine) as client:
        for _ in range(demo_backend.MAX_STORED_REVIEWS + 3):
            client.post("/api/audits", json={"fixture_id": "sample-pr-1"})
    assert len(mine) == demo_backend.MAX_STORED_REVIEWS


# --- Demo UI: a recruiter's path ------------------------------------------------------------------


@pytest.fixture
def demo_mode(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    def no_network(request: httpx.Request) -> httpx.Response:
        raise AssertionError(f"demo mode made a network call: {request.url}")

    monkeypatch.setenv("PRISM_UI_DEMO_MODE", "true")
    monkeypatch.setenv("PRISM_UI_ENVIRONMENT", "production")
    monkeypatch.setattr(ui_session, "transport_override", httpx.MockTransport(no_network))
    yield


def _demo_review() -> AppTest:
    at = AppTest.from_file(str(APP), default_timeout=60)
    at.run()
    _click(at, "Start review: explore the demo")
    _click(at, "Sample PR")
    assert "Fixture pull request" in _html(at)
    return _click(at, "Start review")


def test_demo_review_runs_the_engine_and_shows_real_progress(demo_mode: None) -> None:
    at = _demo_review()
    html = _html(at)
    assert at.query_params["view"] == "review"
    assert html.count("Done</span>") == 7  # every stage reported by the pipeline itself
    assert "Scanner step replayed" in html
    assert "Fixture review: not a GitHub pull request" in html
    assert "Review completed" in html
    scanners = at.dataframe[0].value
    assert list(scanners["Tool"]) == ["bandit", "opengrep", "gitleaks"]
    assert list(scanners["Status"]) == ["SUCCEEDED"] * 3
    events = at.dataframe[-1].value
    assert list(events["Stage"])[0] == "INTAKE" and list(events["Stage"])[-1] == "REPORTING"


def test_demo_findings_show_evidence_and_reasons(demo_mode: None) -> None:
    at = _click(_demo_review(), "View findings")
    table = at.dataframe[0].value
    assert len(table) >= 1 and set(table["Verdict"]) <= {
        "CONFIRMED",
        "NEEDS_REVIEW",
        "INCONCLUSIVE",
        "REJECTED",
    }
    _click(at, "Open finding 2")  # the SQL query, after the confirmed secret
    text = _visible_text(at)
    assert "Rule trace, as recorded" in [e.label for e in at.expander]
    assert "evidence_gate:pass" in text
    assert ">   12" in text  # the flagged line, numbered, from the audited head
    assert SECRET not in text

    at.segmented_control[0].set_value("CONFIRMED").run()
    assert list(at.dataframe[0].value["Verdict"]) == ["CONFIRMED"]
    assert "refunds/settings.py" in "".join(at.dataframe[0].value["Location"])
    assert "«redacted»" in _visible_text(at)
    assert SECRET not in _visible_text(at)


def test_demo_export_offers_both_reports(demo_mode: None) -> None:
    at = _click(_demo_review(), "Export report")
    labels = [d.proto.label for d in at.get("download_button")]
    assert labels == ["Download JSON", "Download Markdown"]
    preview = at.code[-1].value
    assert preview.startswith("# PRISM review report")
    assert "Fixture review" in preview and SECRET not in preview


def test_stored_findings_survive_a_module_reload() -> None:
    """Community Cloud hot-reloads on every push while a visitor's reviews stay in memory."""
    source = load_fixture("sample-pr-1")
    finding = run_review(source, RecordedScannerRunner()).findings[0]
    reloaded = type("Finding", (), {})  # same name, different class
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(present, "Finding", reloaded)
        payload = present.finding_payload(finding)
    assert json.loads(json.dumps(payload))["evidence"]["valid"] is True


def test_demo_finding_can_be_opened_from_its_row(demo_mode: None) -> None:
    at = _click(_demo_review(), "View findings")
    _click(at, "Open finding 1")  # the confirmed one is listed first
    assert at.query_params["finding"].endswith("-005")
    text = _visible_text(at)
    assert "Possible hard-coded secret" in text and "«redacted»" in text
    assert SECRET not in text
    assert "Independent AI verifier" in text and "Not run: no AI model is connected" in text


def test_remediation_is_labelled_as_general_guidance(demo_mode: None) -> None:
    at = _click(_demo_review(), "View findings")
    assert any("General guidance written by PRISM" in c.value for c in at.caption)


def test_filters_hide_rows_but_never_change_the_counts(demo_mode: None) -> None:
    at = _click(_demo_review(), "View findings")
    before = list(at.segmented_control[0].options)
    assert before[:3] == ["All · 8", "CONFIRMED · 1", "NEEDS_REVIEW · 4"]
    at.segmented_control[0].set_value("REJECTED").run()
    assert "Nothing matches these filters" in _html(at)
    assert list(at.segmented_control[0].options) == before


def test_demo_dashboard_lists_this_sessions_reviews(demo_mode: None) -> None:
    at = _click(_demo_review(), "Dashboard")
    table = at.dataframe[0].value
    assert list(table["Source"]) == ["FIXTURE"]
    assert list(table["Status"]) == ["COMPLETED"]
    _click(at, "Open review 1")
    assert at.query_params["view"] == "review"


# --- API-backed states: running, partial, failed ---------------------------------------------

AUDIT_ID = "0193c0de-0000-7000-8000-00000000a0d1"


def _audit(status: str, **extra: Any) -> dict[str, Any]:
    body: dict[str, Any] = {
        "id": AUDIT_ID,
        "source": "FIXTURE",
        "fixture_id": "sample-pr-1",
        "repository": "prism-fixtures/refund-service",
        "pr_number": 1,
        "pr_title": "<img src=x onerror=alert(1)> [x](https://evil.example)",
        "base_sha": "0" * 40,
        "head_sha": "1" * 40,
        "status": status,
        "current_stage": None,
        "is_partial": status == "PARTIAL",
        "failure_reason": None,
        "scanner_mode": "DOCKER",
        "toolchain": {},
        "created_at": "2026-12-11T00:00:00Z",
        "finished_at": None,
        "events": [],
        "scanners": [],
        "counts": {},
        "partial_reasons": [],
        "not_checked": [],
        "ignored_suppressions": [],
    }
    body.update(extra)
    return body


def _event(seq: int, stage: str, state: str) -> dict[str, Any]:
    return {"seq": seq, "at": "2026-12-11T00:00:01Z", "stage": stage, "state": state, "detail": ""}


@pytest.fixture
def api(monkeypatch: pytest.MonkeyPatch) -> FakePrismApi:
    fake = FakePrismApi()
    monkeypatch.setattr(ui_session, "transport_override", fake.transport())
    monkeypatch.setattr(ui_session, "read_session_cookie", lambda: "c" * 43)
    return fake


def _review_page(fake: FakePrismApi, audit: dict[str, Any]) -> AppTest:
    fake.routes[f"GET /api/audits/{AUDIT_ID}"] = audit
    at = AppTest.from_file(str(APP), default_timeout=30)
    at.query_params["view"] = "review"
    at.query_params["audit"] = AUDIT_ID
    at.run()
    assert not at.exception, [e.value for e in at.exception]
    return at


def test_running_review_shows_real_stage_states(api: FakePrismApi) -> None:
    audit = _audit(
        "RUNNING",
        events=[
            _event(1, "INTAKE", "STARTED"),
            _event(2, "INTAKE", "DONE"),
            _event(3, "MANIFEST", "STARTED"),
        ],
    )
    html = _html(_review_page(api, audit))
    assert html.count("Done</span>") == 1
    assert html.count("Running</span>") == 1
    assert html.count("Waiting</span>") == 5
    assert "Review running" in html
    assert "<img src=x" not in html  # repository text never reaches raw HTML


def test_partial_review_states_its_gaps(api: FakePrismApi) -> None:
    audit = _audit(
        "PARTIAL",
        events=[_event(1, "SCANNING", "PARTIAL")],
        scanners=[
            {
                "tool": "bandit",
                "version": "1.9.4",
                "status": "TIMED_OUT",
                "exit_code": None,
                "duration_ms": 60000,
                "findings": 0,
                "error": "tool timed out",
            }
        ],
        partial_reasons=["bandit: TIMED_OUT (tool timed out)"],
        counts={"VERIFIED": 0, "NEEDS_HUMAN_REVIEW": 0, "UNCERTAIN": 0, "REJECTED": 0},
    )
    at = _review_page(api, audit)
    html = _html(at)
    assert "Review completed with gaps" in html
    assert "Done with gaps</span>" in html
    assert "• bandit: TIMED_OUT (tool timed out)" in [t.value for t in at.text]
    assert list(at.dataframe[0].value["Status"]) == ["TIMED_OUT"]


def test_attempts_to_silence_scanners_are_shown_as_plain_text(api: FakePrismApi) -> None:
    notice = "<b>x</b>.py:1: nosec comment"
    at = _review_page(api, _audit("COMPLETED", ignored_suppressions=[notice]))
    assert "Attempts to silence scanners" in _html(at)
    assert f"• {notice}" in [t.value for t in at.text]
    assert "<b>x</b>" not in _html(at)


def test_failed_review_shows_reason_and_no_results(api: FakePrismApi) -> None:
    at = _review_page(api, _audit("FAILED", failure_reason="the fixture content changed"))
    html = _html(at)
    assert "Review failed" in html
    assert "the fixture content changed" in [t.value for t in at.text]
    assert "View findings" not in [b.label for b in at.button]


def test_findings_page_for_unfinished_review_shows_nothing(api: FakePrismApi) -> None:
    api.routes[f"GET /api/audits/{AUDIT_ID}"] = _audit("QUEUED")
    at = AppTest.from_file(str(APP), default_timeout=30)
    at.query_params["view"] = "findings"
    at.query_params["audit"] = AUDIT_ID
    at.run()
    assert "No findings yet" in _html(at)
    assert f"GET /api/audits/{AUDIT_ID}/findings" not in api.paths()


def test_bad_audit_link_is_rejected(api: FakePrismApi) -> None:
    at = AppTest.from_file(str(APP), default_timeout=30)
    at.query_params["view"] = "review"
    at.query_params["audit"] = "../../etc"
    at.run()
    assert not at.exception
    assert "No review has run yet" in _html(at)
    assert not any("etc" in p for p in api.paths())


def test_api_audit_json_round_trips() -> None:
    assert AuditOut.model_validate(json.loads(json.dumps(_audit("COMPLETED")))).id == AUDIT_ID


# --- Reviews of GitHub pull requests -------------------------------------------------------------


def _open(**params: str) -> AppTest:
    at = AppTest.from_file(str(APP), default_timeout=30)
    for key, value in params.items():
        at.query_params[key] = value
    at.run()
    assert not at.exception, [e.value for e in at.exception]
    return at


def _github(status: str, **extra: Any) -> dict[str, Any]:
    fields = {"source": "GITHUB", "fixture_id": None, "repository_id": REPO_ID, "pr_number": 42}
    return _audit(status, **{**fields, "head_sha": "a" * 40, "can_delete": True, **extra})


def test_start_review_sends_the_pull_request_and_the_csrf_token(api: FakePrismApi) -> None:
    api.routes["POST /api/audits"] = httpx.Response(202, json=_github("QUEUED"))
    api.routes[f"GET /api/audits/{AUDIT_ID}"] = _github("QUEUED")
    at = _click(_open(repo=REPO_ID, pr="42"), "Start review")
    sent = next(r for r in api.requests if r.method == "POST")
    assert json.loads(sent.content) == {"repository_id": REPO_ID, "pr_number": 42}
    assert sent.headers["X-CSRF-Token"] == CSRF
    assert at.query_params["audit"] == AUDIT_ID
    assert "Waiting to start" in _html(at)


def test_a_refused_review_says_why(api: FakePrismApi) -> None:
    api.routes["POST /api/audits"] = problem(429, "review-limit", "x", "Today's limit is used.")
    at = _click(_open(repo=REPO_ID, pr="42"), "Start review")
    assert "Today's limit is used." in html.unescape(_html(at))


@pytest.mark.parametrize(
    ("audit", "badge"),
    [
        (_github("COMPLETED"), "Reviewed<"),
        (_github("PARTIAL"), "Reviewed with gaps"),
        (_github("RUNNING"), "Review running"),
        (_github("FAILED"), "Review failed"),
        (_github("CANCELLED"), "Not reviewed"),
        (_github("COMPLETED", head_sha="9" * 40), "New commits since the review"),
        (_github("COMPLETED", repository_id=str(uuid.uuid4())), "Not reviewed"),
    ],
)
def test_pull_request_list_shows_the_true_review_state(
    api: FakePrismApi, audit: dict[str, Any], badge: str
) -> None:
    api.routes["GET /api/audits"] = {"items": [audit]}
    assert badge in _html(_open(repo=REPO_ID))


def test_progress_keeps_refreshing_after_the_page_has_finished(
    api: FakePrismApi, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Streamlit calls the refresh later, when the page's own connection is already closed."""
    refreshes: list[Any] = []

    def fragment(**_: Any) -> Any:
        def keep(func: Any) -> Any:
            refreshes.append(func)
            return func

        return keep

    monkeypatch.setattr(review_views.st, "fragment", fragment)
    path = f"GET /api/audits/{AUDIT_ID}"
    _review_page(api, _github("RUNNING"))
    before = api.paths().count(path)
    refreshes[-1]()
    assert api.paths().count(path) == before + 1


def test_cancel_and_delete_are_offered_only_to_people_who_may(api: FakePrismApi) -> None:
    labels = {b.label for b in _review_page(api, _github("RUNNING", can_delete=False)).button}
    assert "Cancel review" not in labels
    api.routes[f"POST /api/audits/{AUDIT_ID}/cancel"] = _github("CANCELLED")
    _click(_review_page(api, _github("RUNNING")), "Cancel review")
    assert f"POST /api/audits/{AUDIT_ID}/cancel" in api.paths()


def test_deleting_asks_twice(api: FakePrismApi) -> None:
    api.routes[f"DELETE /api/audits/{AUDIT_ID}"] = httpx.Response(204)
    at = _review_page(api, _github("COMPLETED"))
    assert next(b for b in at.button if b.label == "Delete review").disabled
    at.checkbox[0].check().run()
    at = _click(at, "Delete review")
    assert f"DELETE /api/audits/{AUDIT_ID}" in api.paths()
    assert at.query_params["view"] == "dashboard"


# --- Settings ------------------------------------------------------------------------------------


def test_settings_show_limits_and_retention(api: FakePrismApi) -> None:
    page = _html(_open(view="settings"))
    assert "Waiting for activation" in page
    assert "3 of 50" in page and "90 days, then deleted" in page


def test_only_repository_admins_are_offered_deletion(api: FakePrismApi) -> None:
    assert "Delete all reviews" not in {b.label for b in _open(view="settings").button}
    api.routes["GET /api/repositories"]["items"][0]["permission"] = "admin"
    path = f"DELETE /api/repositories/{REPO_ID}/reviews"
    api.routes[path] = {"deleted_reviews": 4}
    at = _open(view="settings")
    at.checkbox[0].check().run()
    at = _click(at, "Delete all reviews")
    assert path in api.paths() and "4 review(s) were permanently deleted" in _html(at)


@pytest.mark.parametrize(
    ("revoked", "text"),
    [(True, "GitHub confirmed"), (False, "GitHub did not confirm")],
)
def test_disconnecting_reports_what_github_said(
    api: FakePrismApi, revoked: bool, text: str
) -> None:
    def disconnect(request: httpx.Request) -> httpx.Response:
        assert request.headers["X-CSRF-Token"] == CSRF
        api.routes["GET /api/me"] = httpx.Response(401)
        return httpx.Response(200, json={"revoked_at_github": revoked})

    api.routes["POST /api/me/disconnect"] = disconnect
    at = _open(view="settings")
    next(c for c in at.checkbox if c.label.startswith("Sign me out")).check().run()
    assert text in _html(_click(at, "Disconnect GitHub"))


def test_settings_in_the_demo_offer_nothing_to_delete(demo_mode: None) -> None:
    at = _open()
    _click(at, "Start review: explore the demo")
    at = _click(at, "Settings")
    assert "Nothing to set in the demo" in _html(at)
    assert len(at.checkbox) == 0


# --- What moves, and why ---------------------------------------------------------------------


def _finished(**extra: Any) -> dict[str, Any]:
    stages = ("INTAKE", "MANIFEST", "SCANNING", "EVIDENCE", "DEDUPLICATION", "VERDICTS")
    events = [_event(n, stage, "DONE") for n, stage in enumerate((*stages, "REPORTING"), 1)]
    counts = {"VERIFIED": 1, "NEEDS_HUMAN_REVIEW": 0, "UNCERTAIN": 0, "REJECTED": 0}
    return _audit("COMPLETED", events=events, counts=counts, **extra)


def test_opening_an_old_review_plays_no_progress(api: FakePrismApi) -> None:
    """Movement stands for news. A review that ended earlier must not look like it just ran."""
    html = _html(_review_page(api, _finished()))
    assert html.count("Done</span>") == 7
    assert " is-new" not in html
    assert "prism-spec is-lit" in html and "is-fresh" not in html


def test_only_the_stages_that_changed_move(api: FakePrismApi) -> None:
    running = _audit("RUNNING", events=[_event(1, "INTAKE", "STARTED")])
    at = _review_page(api, running)
    assert "prism-spec is-working" in _html(at)  # and no verdict is lit or counted
    assert "is-lit" not in _html(at) and " is-new" not in _html(at)

    more = [*running["events"], _event(2, "INTAKE", "DONE"), _event(3, "MANIFEST", "STARTED")]
    api.routes[f"GET /api/audits/{AUDIT_ID}"] = {**running, "events": more}
    assert _html(at.run()).count(" is-new") == 2  # Intake finished, Manifest started

    api.routes[f"GET /api/audits/{AUDIT_ID}"] = _finished()
    html = _html(at.run())
    assert "prism-spec is-fresh" in html
    assert _html(at.run()) == html  # a rerun without news replays nothing


def test_failed_review_lights_no_verdict_and_claims_no_scan(api: FakePrismApi) -> None:
    events = [_event(1, "INTAKE", "FAILED")]
    html = _html(_review_page(api, _audit("FAILED", events=events, failure_reason="gone")))
    assert "Review failed" in html
    assert "prism-spec " not in html
    assert "Scanners ran in Docker" not in html  # it stopped before any scanner started


def test_confirmed_findings_are_read_first(demo_mode: None) -> None:
    at = _click(_demo_review(), "View findings")
    assert at.dataframe[0].value["Verdict"].iloc[0] == "CONFIRMED"
    assert "Decided by<br>fixed rules" in _html(at)
    assert "Not run: no AI model is connected" in _html(at)
