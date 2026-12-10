"""Review pages: sample pull request, review progress, findings, export and dashboard.

Everything shown comes from the API (or, in the public demo, the in-process demo backend that
runs the real engine). These pages compute nothing beyond counts. Repository text (titles,
paths, code, diffs, scanner messages) is shown only through st.text, st.code or st.dataframe;
calls that render Markdown get string literals (NFR-SEC-9, enforced by test_ui_boundary).
"""

import uuid
from datetime import datetime

import streamlit as st

from prism.api.schemas import AuditOut, FindingOut, MeResponse
from prism_ui import components as ui
from prism_ui.api_client import ApiError, PrismApi
from prism_ui.settings import get_ui_settings
from prism_ui.verdicts import DISPLAY_ORDER, VERDICTS, present

FIXTURE_ID = "sample-pr-1"
TERMINAL = frozenset({"COMPLETED", "PARTIAL", "FAILED", "CANCELLED"})
STAGES: tuple[tuple[str, str], ...] = (
    ("INTAKE", "Intake"),
    ("MANIFEST", "Manifest"),
    ("SCANNING", "Scanners"),
    ("EVIDENCE", "Evidence check"),
    ("DEDUPLICATION", "Deduplication"),
    ("VERDICTS", "Verdicts"),
    ("REPORTING", "Report"),
)
EVENT_STATES: dict[str, ui.StageState] = {
    "STARTED": "running",
    "DONE": "done",
    "PARTIAL": "partial",
    "FAILED": "failed",
}
SCANNER_PLAN = {
    "Tool": ["Bandit 1.9.4", "Opengrep 2.1.0", "Gitleaks 8.30.1", "OSV-Scanner"],
    "Checks": ["Python security", "PRISM-owned pattern rules", "Secrets", "Dependencies"],
    "Status": [
        "Integrated (Docker, network off)",
        "Integrated (Docker, network off)",
        "Integrated (Docker, network off)",
        "Not integrated (planned)",
    ],
}


def _go(**params: str) -> None:
    st.query_params.clear()
    for key, value in params.items():
        st.query_params[key] = value
    st.rerun()


def fixture_notice() -> None:
    ui.notice(
        "Fixture pull request",
        "A controlled sample stored in PRISM's own repository, not a GitHub repository. Its "
        "code is intentionally insecure and is never imported or run.",
        "warn",
    )


def scanner_mode_notice(mode: str | None) -> None:
    if mode == "RECORDED":
        ui.notice(
            "Scanner step replayed",
            "Scanner output was recorded from a real run of the pinned prism-scanners image "
            "(network disabled, read-only source) on this exact fixture. Every later stage ran "
            "live for this review. The replay refuses to run if the fixture changes.",
            "info",
        )
    elif mode == "DOCKER":
        ui.notice(
            "Scanners ran in Docker",
            "Bandit, Opengrep and Gitleaks ran in the prism-scanners container with the network "
            "disabled, the source mounted read-only and resource limits applied.",
            "info",
        )


def _audit_id(client: PrismApi) -> uuid.UUID | None:
    """The review named in ?audit=, or the newest one; None if there is none."""
    raw = st.query_params.get("audit")
    if raw is not None:
        try:
            return uuid.UUID(raw)
        except ValueError:
            return None
    items = client.audits().items
    return uuid.UUID(items[0].id) if items else None


def _no_review_yet() -> None:
    ui.notice(
        "No review has run yet",
        "Start one from the sample pull request. Reviews of GitHub pull requests need the "
        "GitHub App, which is not registered yet.",
        "neutral",
    )
    if st.button("Open the sample pull request", type="primary"):
        _go(view="sample")


def _when(value: datetime | None) -> str:
    return value.strftime("%Y-%m-%d %H:%M:%S UTC") if value else "—"


# --- Sample pull request -------------------------------------------------------------------


def sample_view(client: PrismApi, me: MeResponse) -> None:
    ui.section("Sample pull request", "A labelled fixture for demonstrating a complete review.")
    fixture_notice()
    fixture = client.fixture(FIXTURE_ID)
    st.code(
        f"{fixture.repository} #{fixture.number}   fixture head {fixture.head_sha[:12]}",
        language=None,
    )
    st.text(fixture.title)
    st.text(f"{fixture.head_ref} → {fixture.base_ref}")
    ui.badges(("Fixture: not a GitHub pull request", "warn"), ("Python changes", "ok"))
    c1, c2, c3 = st.columns(3)
    with c1:
        ui.stat_card("Changed files", len(fixture.files))
    with c2:
        ui.stat_card("Lines added", sum(f.additions for f in fixture.files))
    with c3:
        ui.stat_card("Lines removed", sum(f.deletions for f in fixture.files))

    ui.section("Run the review", "Intake, manifest, scanners, evidence, dedupe, verdicts, report.")
    if get_ui_settings().demo_mode:
        st.caption(
            "Public demo: the scanner step is replayed from a recorded run of the real scanner "
            "image; every other stage runs now, in your session."
        )
    else:
        st.caption("Queued for the PRISM worker, which runs the Docker-isolated scanners.")
    if st.button("Start review", type="primary"):
        try:
            audit = client.create_audit(FIXTURE_ID, me.csrf_token)
        except ApiError as exc:
            ui.notice("The review could not start", "The API refused the request.", "danger")
            st.text(exc.title)
            return
        _go(view="review", audit=audit.id)

    ui.section("Changed files", "Diffs computed from the fixture's base and head trees.")
    for changed in fixture.files:
        st.text(f"{changed.path}  ({changed.status}, +{changed.additions} -{changed.deletions})")
        st.code(changed.diff or "(no diff)", language="diff")


# --- Review progress -------------------------------------------------------------------------


def _stage_states(audit: AuditOut) -> list[tuple[str, ui.StageState]]:
    last: dict[str, str] = {}
    for event in audit.events:
        last[event.stage] = event.state
    done = audit.status in TERMINAL
    states: list[tuple[str, ui.StageState]] = []
    for key, label in STAGES:
        state = last.get(key)
        if state is not None:
            states.append((label, EVENT_STATES.get(state, "failed")))
        else:
            states.append((label, "skipped" if done else "pending"))
    return states


def review_view(client: PrismApi) -> None:
    ui.section("Review progress", "Stages and scanner results from this review's own events.")
    audit_id = _audit_id(client)
    if audit_id is None:
        _no_review_yet()
        return

    @st.fragment(run_every=2)
    def progress() -> None:
        audit = client.audit(audit_id)
        _progress(audit)
        if audit.status in TERMINAL:
            # Stop polling: rerun the page once so the fragment is not scheduled again.
            if not st.session_state.get(f"prism_done_{audit_id}"):
                st.session_state[f"prism_done_{audit_id}"] = True
                st.rerun()

    if st.session_state.get(f"prism_done_{audit_id}"):
        _progress(client.audit(audit_id))
    else:
        progress()


def _progress(audit: AuditOut) -> None:
    if audit.source == "FIXTURE":
        ui.badges(("Fixture review: not a GitHub pull request", "warn"))
    st.code(
        f"{audit.repository} #{audit.pr_number}   head {audit.head_sha[:12]}   "
        f"status {audit.status}",
        language=None,
    )
    st.text(audit.pr_title)
    ui.pipeline_stepper(_stage_states(audit))

    if audit.status == "COMPLETED":
        ui.notice("Review completed", "Every stage finished and every scanner ran.", "ok")
    elif audit.status == "PARTIAL":
        ui.notice(
            "Review completed with gaps",
            "Some coverage is missing. The findings below are real but incomplete.",
            "warn",
        )
        for reason in audit.partial_reasons:
            st.text(f"• {reason}")
    elif audit.status == "FAILED":
        ui.notice("Review failed", "No report was produced. The reason is below.", "danger")
        st.text(audit.failure_reason or "unknown")
    else:
        ui.notice("Review running", "This page refreshes every two seconds.", "info")

    scanner_mode_notice(audit.scanner_mode)
    if audit.scanners:
        ui.section("Scanners", "One row per tool. Failures and timeouts are shown, not hidden.")
        st.dataframe(
            {
                "Tool": [s.tool for s in audit.scanners],
                "Version": [s.version for s in audit.scanners],
                "Status": [s.status for s in audit.scanners],
                "Results": [s.findings for s in audit.scanners],
                "Duration (ms)": [s.duration_ms for s in audit.scanners],
                "Error": [s.error or "" for s in audit.scanners],
            },
            hide_index=True,
            width="stretch",
        )
    if audit.toolchain:
        st.dataframe(
            {
                "Toolchain": ["Scanner mode", "Image", "Recorded at", "Rules"],
                "Value": [
                    str(audit.toolchain.get("scanner_mode", "")),
                    str(audit.toolchain.get("image", "")),
                    str(audit.toolchain.get("recorded_at") or "not applicable"),
                    str(audit.toolchain.get("rules", "")),
                ],
            },
            hide_index=True,
            width="stretch",
        )

    if audit.status in ("COMPLETED", "PARTIAL"):
        ui.section("Outcome", "Counts by verdict. Zero findings never means secure.")
        cols = st.columns(len(DISPLAY_ORDER))
        for col, status in zip(cols, DISPLAY_ORDER, strict=True):
            with col:
                ui.stat_card(VERDICTS[status].label, audit.counts.get(status, 0))
        a, b = st.columns(2)
        if a.button("View findings", type="primary", width="stretch"):
            _go(view="findings", audit=audit.id)
        if b.button("Export report", width="stretch"):
            _go(view="export", audit=audit.id)

    if audit.events:
        ui.section("Event log", "Recorded by the pipeline as each stage started and finished.")
        st.dataframe(
            {
                "#": [e.seq for e in audit.events],
                "Time (UTC)": [e.at.strftime("%H:%M:%S.%f")[:-3] for e in audit.events],
                "Stage": [e.stage for e in audit.events],
                "State": [e.state for e in audit.events],
                "Detail": [e.detail for e in audit.events],
            },
            hide_index=True,
            width="stretch",
        )
    if audit.not_checked:
        ui.section("Not checked", "Limits of this review, stated so nothing is assumed.")
        for item in audit.not_checked:
            st.text(f"• {item}")


# --- Findings -------------------------------------------------------------------------------


FILTERS: tuple[str, ...] = ("All", "CONFIRMED", "NEEDS_REVIEW", "INCONCLUSIVE", "REJECTED")


def findings_view(client: PrismApi) -> None:
    ui.section(
        "Findings",
        "Scanner results after the evidence check, deduplication and deterministic verdicts.",
    )
    audit_id = _audit_id(client)
    if audit_id is None:
        _no_review_yet()
        ui.verdict_legend()
        return
    audit = client.audit(audit_id)
    if audit.status not in ("COMPLETED", "PARTIAL"):
        ui.notice("No findings yet", "This review has not finished.", "neutral")
        return
    if audit.source == "FIXTURE":
        ui.badges(("Fixture review: not a GitHub pull request", "warn"))
    items = client.findings(audit_id).items
    if not items:
        ui.notice(
            "No findings",
            "The scanners reported nothing that passed validation. This is not a statement "
            "that the code is secure.",
            "neutral",
        )
        return
    choice = st.selectbox("Filter by verdict", FILTERS)
    shown = [f for f in items if choice == "All" or present(f.status)[0].label == choice]
    if not shown:
        ui.notice("Nothing matches this filter", "Choose another verdict.", "neutral")
        return
    event = st.dataframe(
        {
            "ID": [f.public_id for f in shown],
            "Verdict": [present(f.status)[0].label for f in shown],
            "Severity": [f.severity for f in shown],
            "Finding": [f.title for f in shown],
            "Location": [f"{f.path}:{f.start_line}" for f in shown],
            "Introduced": ["yes" if f.introduced else "pre-existing" for f in shown],
            "Sources": [", ".join(f.sources) for f in shown],
        },
        hide_index=True,
        width="stretch",
        on_select="rerun",
        selection_mode="single-row",
        key="prism-findings-table",
    )
    rows = event.selection.rows if event is not None else []
    selected = shown[rows[0]] if rows else shown[0]
    st.caption("Select a row to open its evidence. The first finding is shown by default.")
    finding_detail(selected)
    ui.verdict_legend()


def finding_detail(finding: FindingOut) -> None:
    ui.section("Finding detail", "Exact lines from the audited head, and how the verdict was set.")
    ui.verdict_badge(finding.status)
    st.text(f"{finding.public_id}: {finding.title}")
    st.text(
        f"{finding.severity} severity · {finding.confidence} confidence · "
        f"{finding.cwe or 'no CWE'} · {finding.category}"
    )
    where = "introduced by this pull request" if finding.introduced else "pre-existing line"
    st.text(f"{finding.path}, lines {finding.start_line}–{finding.end_line} ({where})")

    st.caption("Why this verdict")
    st.text(finding.status_explanation or finding.status_reason)
    st.caption("Rule trace (deterministic)")
    st.code(" > ".join(finding.rule_trace), language=None)

    st.caption("Evidence at the audited commit")
    if finding.evidence.valid and finding.evidence.lines:
        marked = range(finding.evidence.start_line, finding.evidence.end_line + 1)
        st.code(
            "\n".join(
                f"{'>' if n in marked else ' '} {n:>4}  {text}"
                for n, text in finding.evidence.lines
            ),
            language=None,
        )
    else:
        ui.notice(
            "Evidence check failed",
            "The reported location does not match the audited commit.",
            "danger",
        )
        st.text(finding.evidence.error or "unknown")

    st.caption("Scanner rules that reported it")
    st.code("\n".join(finding.sources), language=None)
    st.caption("Scanner messages (tool output, shown as text)")
    for message in finding.messages:
        st.text(f"• {message}")


# --- Export ---------------------------------------------------------------------------------


def export_view(client: PrismApi) -> None:
    ui.section("Export", "JSON and Markdown reports generated from this review.")
    audit_id = _audit_id(client)
    if audit_id is None:
        _no_review_yet()
        return
    audit = client.audit(audit_id)
    if audit.status not in ("COMPLETED", "PARTIAL"):
        ui.notice("Nothing to export yet", "The report exists once the review finishes.", "neutral")
        return
    if audit.source == "FIXTURE":
        ui.badges(("Fixture review: not a GitHub pull request", "warn"))
    report_json = client.report_file(audit_id, "json")
    report_md = client.report_file(audit_id, "md")
    a, b = st.columns(2)
    with a:
        st.download_button(
            "Download JSON",
            report_json,
            file_name=f"prism-{audit_id}.json",
            mime="application/json",
            width="stretch",
        )
    with b:
        st.download_button(
            "Download Markdown",
            report_md,
            file_name=f"prism-{audit_id}.md",
            mime="text/markdown",
            width="stretch",
        )
    st.caption("Markdown preview (shown as source text, not rendered)")
    st.code(report_md.decode("utf-8", errors="replace"), language="markdown")


# --- Dashboard ------------------------------------------------------------------------------


def dashboard_view(client: PrismApi) -> None:
    demo = get_ui_settings().demo_mode
    if demo:
        ui.section("Dashboard", "Reviews started in this browser session.")
    else:
        ui.section("Dashboard", "Reviews you started.")
    audits = client.audits().items
    c1, c2, c3 = st.columns(3)
    if not audits:
        with c1:
            ui.stat_card("Reviews", None, unavailable_reason="no review has run yet")
        with c2:
            ui.stat_card("Findings", None, unavailable_reason="no review has run yet")
        with c3:
            ui.stat_card("Needs review", None, unavailable_reason="no review has run yet")
        _no_review_yet()
    else:
        finished = [a for a in audits if a.status in ("COMPLETED", "PARTIAL")]
        with c1:
            ui.stat_card("Reviews", len(audits))
        with c2:
            ui.stat_card("Findings", sum(sum(a.counts.values()) for a in finished))
        with c3:
            ui.stat_card(
                "Needs review", sum(a.counts.get("NEEDS_HUMAN_REVIEW", 0) for a in finished)
            )
        table: dict[str, list[object]] = {
            "#": list(range(1, len(audits) + 1)),
            "Started": [_when(a.created_at) for a in audits],
            "Pull request": [f"{a.repository} #{a.pr_number}" for a in audits],
            "Source": [a.source for a in audits],
            "Status": [a.status for a in audits],
            "Scanners": [a.scanner_mode or "" for a in audits],
        }
        for status in DISPLAY_ORDER:
            table[VERDICTS[status].label] = [a.counts.get(status, 0) for a in audits]
        st.dataframe(table, hide_index=True, width="stretch")
        # Options are row numbers with PRISM-generated text only (no repository text).
        index = st.selectbox(
            "Open a review",
            range(len(audits)),
            format_func=lambda i: f"#{i + 1}  {_when(audits[i].created_at)}  {audits[i].status}",
        )
        if st.button("Open review", type="primary"):
            _go(view="review", audit=audits[index].id)
    ui.section("Scanners", "Pinned in the prism-scanners image (TECH_STACK D-07 to D-11).")
    st.dataframe(SCANNER_PLAN, hide_index=True, width="stretch")
