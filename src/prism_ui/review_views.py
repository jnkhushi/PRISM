"""Review pages: sample pull request, review progress, findings, export and dashboard.

Everything shown comes from the API (or, in the public demo, the in-process demo backend that
runs the real engine). These pages compute nothing beyond counts, durations between recorded
events and the checksum of a downloaded file. Repository text (titles, paths, code, diffs,
scanner messages) is shown only through st.text, st.code or st.dataframe; calls that render
Markdown get string literals (NFR-SEC-9, enforced by test_ui_boundary).
"""

import hashlib
import uuid
from collections import Counter
from datetime import UTC, date, datetime, timedelta

import streamlit as st

from prism.api.schemas import AuditOut, FindingOut, MeResponse
from prism_ui import components as ui
from prism_ui import session
from prism_ui.api_client import ApiError, PrismApi
from prism_ui.guidance import GUIDANCE, OTHER_LABEL, category_label
from prism_ui.help_view import get_started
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
STATUS_TONES: dict[str, ui.Tone] = {
    "COMPLETED": "ok",
    "PARTIAL": "warn",
    "FAILED": "danger",
    "RUNNING": "info",
    "QUEUED": "info",
    "CANCELLED": "neutral",
}
FILE_STATES = {
    "added": "New file",
    "modified": "Changed",
    "removed": "Removed",
    "renamed": "Renamed",
}
SCANNER_MODES = {
    "RECORDED": "Replayed from a recorded run of the real image",
    "DOCKER": "Ran in Docker for this review",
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
    session.open_page(params)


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
    ui.empty_state(
        "No review has run yet",
        "Open a pull request in one of your repositories, or start with the labelled sample.",
    )
    with st.container(horizontal=True, horizontal_alignment="center"):
        if not get_ui_settings().demo_mode and st.button("Choose a repository"):
            _go()
        if st.button("Open the sample pull request", type="primary"):
            _go(view="sample")


def _identity(audit: AuditOut) -> None:
    """Which pull request and commit this page is about."""
    with st.container(key="prism-ident-audit"):
        st.text(f"{audit.repository} #{audit.pr_number} · head {audit.head_sha[:12]}")
        with st.container(key="prism-title-audit"):
            st.text(audit.pr_title)
        if audit.source == "FIXTURE":
            ui.badges(("Fixture review: not a GitHub pull request", "warn"))


def _when(value: datetime | None) -> str:
    return value.strftime("%Y-%m-%d %H:%M:%S UTC") if value else "—"


# --- Sample pull request -------------------------------------------------------------------


def sample_view(client: PrismApi, me: MeResponse) -> None:
    ui.page_header("Sample pull request", "A labelled fixture for running a complete review.")
    fixture = client.fixture(FIXTURE_ID)
    with st.container(key="prism-ident-sample"):
        st.text(f"{fixture.repository} #{fixture.number} · head {fixture.head_sha[:12]}")
        with st.container(key="prism-title-sample"):
            st.text(fixture.title)
        with st.container(key="prism-branch-sample"):
            st.text(f"{fixture.head_ref} → {fixture.base_ref}")
        ui.badges(("Fixture: not a GitHub pull request", "warn"), ("Python changes", "info"))
    ui.metrics(
        ui.Metric("Changed files", len(fixture.files)),
        ui.Metric("Lines added", sum(f.additions for f in fixture.files)),
        ui.Metric("Lines removed", sum(f.deletions for f in fixture.files)),
    )
    with st.container(key="prism-split-sample"):
        side, main = st.columns([5, 8], gap="large")
    with side, st.container(key="prism-panel-run"):
        _run_panel(client, me)
    with main:
        ui.section("Changed files", "Diffs computed from the fixture's base and head trees.")
        for n, changed in enumerate(fixture.files, start=1):
            with st.container(key=f"prism-file-{n}"):
                with st.container(key=f"prism-head-{n}", horizontal=True):
                    st.text(changed.path, width="stretch")
                    ui.diffstat(
                        changed.additions, changed.deletions, FILE_STATES.get(changed.status)
                    )
                st.code(changed.diff or "(no diff)", language="diff")


def _run_panel(client: PrismApi, me: MeResponse) -> None:
    ui.section("Run the review", "Seven stages, from pinned commit to report.")
    if get_ui_settings().demo_mode:
        st.caption(
            "Public demo: the scanner step is replayed from a recorded run of the real scanner "
            "image; every other stage runs now, in your session."
        )
    else:
        st.caption("Queued for the PRISM worker, which runs the Docker-isolated scanners.")
    if st.button("Start review", type="primary", width="stretch", icon=":material/play_arrow:"):
        try:
            audit = client.create_audit(FIXTURE_ID, me.csrf_token)
        except ApiError as exc:
            ui.notice("The review could not start", "The API refused the request.", "danger")
            st.text(exc.title)
            return
        watch(audit.id)
        _go(view="review", audit=audit.id)
    fixture_notice()


# --- Review progress -------------------------------------------------------------------------


def watch(audit_id: str) -> None:
    """Remember that this person started the review, so its stages count as news to them."""
    st.session_state[f"prism_watch_{audit_id}"] = True


def _news(audit: AuditOut, states: list[tuple[str, ui.StageState]]) -> tuple[set[str], bool]:
    """Which stages changed since they were last shown, and whether the review ended in view.

    Movement follows recorded events: opening an old review animates nothing, and a page that
    refreshes without a change keeps what it had (the same HTML, so nothing replays).
    """
    key, visit = f"prism_seen_{audit.id}", session.visits()
    now = dict(states)
    seen = st.session_state.get(key)
    if seen is not None and seen["states"] == now:
        if seen["visit"] != visit:
            seen = {"states": now, "visit": visit, "changed": set(), "ended": False}
    else:
        watched = bool(st.session_state.pop(f"prism_watch_{audit.id}", False))
        before = seen["states"] if seen is not None else {}
        news = seen is not None or watched
        seen = {
            "states": now,
            "visit": visit,
            "changed": {
                name for name, state in states if news and state != before.get(name, "pending")
            },
            "ended": news and audit.status in ("COMPLETED", "PARTIAL"),
        }
    st.session_state[key] = seen
    return seen["changed"], seen["ended"]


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


def _stage_timings(audit: AuditOut) -> dict[str, str]:
    """Time between a stage's own STARTED event and its last one. Nothing is estimated."""
    labels = dict(STAGES)
    started: dict[str, datetime] = {}
    timings: dict[str, str] = {}
    for event in audit.events:
        if event.stage not in labels:
            continue
        if event.state == "STARTED":
            started[event.stage] = event.at
        elif event.stage in started:
            ms = (event.at - started[event.stage]).total_seconds() * 1000
            timings[labels[event.stage]] = _duration(ms)
    if audit.scanner_mode == "RECORDED" and "Scanners" in timings:
        timings["Scanners"] = "replayed"  # the milliseconds would time the replay, not a scan
    return timings


def _duration(ms: float) -> str:
    if ms < 1:
        return "under 1 ms"
    return f"{ms / 1000:.1f} s" if ms >= 1000 else f"{ms:.0f} ms"


def review_view(client: PrismApi, me: MeResponse) -> None:
    ui.page_header("Review progress", "Stages and scanner results from this review's own events.")
    audit_id = _audit_id(client)
    if audit_id is None:
        _no_review_yet()
        return

    @st.fragment(run_every=2)
    def progress() -> None:
        # This runs again after the page has finished and closed its own connection, so each
        # refresh opens one for itself.
        with session.api() as live:
            try:
                audit = live.audit(audit_id)
            except ApiError as exc:
                ui.notice("Could not refresh this review", exc.detail or exc.title, "warn")
                return
            if audit.status in TERMINAL:
                # Stop polling: rerun the page once so the fragment is not scheduled again.
                st.session_state[f"prism_done_{audit_id}"] = True
                st.rerun()
            _progress(live, me, audit)

    if st.session_state.get(f"prism_done_{audit_id}"):
        _progress(client, me, client.audit(audit_id))
    else:
        progress()


def _progress(client: PrismApi, me: MeResponse, audit: AuditOut) -> None:
    _identity(audit)
    states = _stage_states(audit)
    changed, ended = _news(audit, states)
    with st.container(key="prism-panel-pipeline"):
        ui.pipeline_stepper(states, _stage_timings(audit), changed)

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
    elif audit.status == "CANCELLED":
        ui.notice("Review cancelled", "It was stopped before finishing. No results were kept.")
    elif audit.status == "QUEUED":
        ui.notice("Waiting to start", "It starts when the reviews ahead of it finish.", "info")
    else:
        ui.notice("Review running", "This page refreshes every two seconds.", "info")

    if audit.status in ("COMPLETED", "PARTIAL"):
        with st.container(key="prism-panel-outcome"):
            ui.section("Outcome", "Counts by verdict. Zero findings never means secure.")
            ui.spectrum(audit.counts, "fresh" if ended else "lit")
            with st.container(horizontal=True):
                if st.button("View findings", type="primary"):
                    _go(view="findings", audit=audit.id)
                if st.button("Export report"):
                    _go(view="export", audit=audit.id)
    elif audit.status in ("QUEUED", "RUNNING"):
        with st.container(key="prism-panel-outcome"):
            ui.section("Outcome", "No verdict exists until every stage has finished.")
            ui.spectrum({}, "working" if audit.status == "RUNNING" else "dark")

    _manage(client, me, audit)
    with st.container(key="prism-split-review"):
        main, side = st.columns([8, 5], gap="large")
    with main:
        _run_records(audit)
    with side:
        _provenance(audit)


def _manage(client: PrismApi, me: MeResponse, audit: AuditOut) -> None:
    """Cancel or delete, for people the API says may do it."""
    if not audit.can_delete:
        return
    audit_id = uuid.UUID(audit.id)
    try:
        if audit.status not in TERMINAL:
            if st.button("Cancel review"):
                client.cancel_audit(audit_id, me.csrf_token)
                st.rerun()
            return
        with st.expander("Delete this review"):
            st.caption("Removes its findings and report for everyone. This cannot be undone.")
            sure = st.checkbox("Yes, delete this review permanently")
            if st.button("Delete review", disabled=not sure):
                client.delete_audit(audit_id, me.csrf_token)
                _go(view="dashboard")
    except ApiError as exc:
        ui.notice("That did not work", exc.detail or exc.title, "warn")


def _run_records(audit: AuditOut) -> None:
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
    if audit.events:
        ui.section("Event log", "Recorded by the pipeline as each stage started and finished.")
        st.dataframe(
            {
                "#": list(range(1, len(audit.events) + 1)),
                "Time (UTC)": [e.at.strftime("%H:%M:%S.%f")[:-3] for e in audit.events],
                "Stage": [e.stage for e in audit.events],
                "State": [e.state for e in audit.events],
                "Detail": [e.detail for e in audit.events],
            },
            hide_index=True,
            width="stretch",
            height="content",
        )


def _provenance(audit: AuditOut) -> None:
    ui.section("Provenance", "Where the scanner results came from.")
    if audit.scanners:
        scanner_mode_notice(audit.scanner_mode)
    else:
        st.caption("This review has no recorded scanner runs.")
    if audit.toolchain:
        ui.facts(
            ("Scanner mode", audit.toolchain.get("scanner_mode", "")),
            ("Image", audit.toolchain.get("image", "")),
            ("Recorded at", audit.toolchain.get("recorded_at") or "not applicable"),
            ("Rules", audit.toolchain.get("rules", "")),
            ("Review started", _when(audit.created_at)),
            ("Review finished", _when(audit.finished_at)),
        )
    if audit.ignored_suppressions:
        ui.section(
            "Attempts to silence scanners",
            "Found in the code and ignored. The scanners checked these places anyway.",
        )
        for item in audit.ignored_suppressions:
            st.text(f"• {item}")
    if audit.not_checked:
        ui.section("Not checked", "Limits of this review, stated so nothing is assumed.")
        with st.container(key="prism-notes"):
            for item in audit.not_checked:
                st.text(item)


# --- Findings -------------------------------------------------------------------------------


FILTERS: tuple[str, ...] = ("All", "CONFIRMED", "NEEDS_REVIEW", "INCONCLUSIVE", "REJECTED")
ORIGIN_FILTERS: tuple[str, ...] = ("All lines", "Added by this PR", "Already there")
SEVERITY_FILTERS: tuple[str, ...] = ("All", *ui.SEVERITIES)
CATEGORY_FILTERS: tuple[str, ...] = ("All", *(g.label for g in GUIDANCE.values()), OTHER_LABEL)
LANGUAGES = {".py": "python", ".pyi": "python", ".yaml": "yaml", ".yml": "yaml", ".json": "json"}


def findings_view(client: PrismApi, me: MeResponse) -> None:
    ui.page_header(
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
        ui.empty_state("No findings yet", "This review has not finished.")
        return
    _identity(audit)
    if audit.status == "PARTIAL":
        ui.notice(
            "This review has gaps",
            "Some coverage is missing, so this list may be incomplete. The review page says why.",
            "warn",
        )
    items = client.findings(audit_id).items
    if not items:
        ui.empty_state(
            "No findings",
            "The scanners reported nothing that passed validation. This is not a statement "
            "that the code is secure.",
        )
        return
    shown = sorted(_filtered(items), key=lambda f: (not f.introduced, *_weight(f)))
    if not shown:
        ui.notice("Nothing matches these filters", "Change a filter or the search.", "neutral")
        return
    wanted = st.query_params.get("finding")
    selected = next((f for f in shown if f.public_id == wanted), shown[0])
    turn = "a" if session.visit(selected.public_id, "prism_shown_finding") % 2 else "b"
    # Three panes: what was reported, the code it points at, and what the rules made of it.
    with st.container(key="prism-desk"):
        reported, code, ruling = st.columns([3, 6, 3], gap=None)
    with reported, st.container(key="prism-list-findings"):
        previous = None
        for n, finding in enumerate(shown, start=1):
            if finding.introduced != previous:
                previous = finding.introduced
                count = sum(f.introduced == previous for f in shown)
                ui.list_heading(
                    "On lines this pull request adds" if previous else "Already there before", count
                )
            _finding_row(n, finding, selected=finding is selected)
    with code, st.container(key=f"prism-detail-{turn}"):
        finding_code(selected, audit)
        _feedback(client, me, audit, selected)
    with ruling, st.container(key="prism-ruling"):
        finding_ruling(selected)
    with st.expander("Table view"):
        _findings_table(shown)


def _weight(finding: FindingOut) -> tuple[int, int]:
    """Order for reading: confirmed before undecided before rejected, then by severity."""
    known = finding.status in DISPLAY_ORDER
    return (
        DISPLAY_ORDER.index(finding.status) if known else DISPLAY_ORDER.index("UNCERTAIN"),
        -ui.SEVERITY_LEVELS.get(finding.severity, 0),
    )


def _filtered(items: list[FindingOut]) -> list[FindingOut]:
    """Display filters only: every finding stays counted in the bar above."""
    totals = Counter(present(f.status)[0].label for f in items)
    totals["All"] = len(items)  # type: ignore[index]
    verdict = st.segmented_control(
        "Filter by verdict",
        FILTERS,
        default="All",
        required=True,
        format_func=lambda name: f"{name} · {totals[name]}",
        label_visibility="collapsed",
    )
    with st.container(key="prism-filters"):
        c0, c2, c3, c4 = st.columns([3, 3, 3, 5], vertical_alignment="bottom")
    origin = c0.selectbox("Origin", ORIGIN_FILTERS)
    severity = c2.selectbox("Severity", SEVERITY_FILTERS)
    category = c3.selectbox("Category", CATEGORY_FILTERS)
    query = c4.text_input("Search title, file or rule", icon=":material/search:")
    needle = query.strip().casefold()
    return [
        f
        for f in items
        if (origin == "All lines" or f.introduced == (origin == "Added by this PR"))
        and (verdict == "All" or present(f.status)[0].label == verdict)
        and (severity == "All" or f.severity == severity)
        and (category == "All" or category_label(f.category) == category)
        and needle in f"{f.public_id} {f.title} {f.path} {' '.join(f.sources)}".casefold()
    ]


def _finding_row(n: int, finding: FindingOut, *, selected: bool) -> None:
    suffix = f"-{present(finding.status)[0].css}" + ("-selected" if selected else "")
    with st.container(key=f"prism-row-finding-{n}{suffix}"):
        with st.container(key=f"prism-cell-finding-{n}"):
            # Titles can fall back to scanner text, and paths come from the repository.
            st.text(finding.title)
            st.text(f"{finding.path}:{finding.start_line}")
        ui.finding_tags(finding.severity, finding.status)
        if ui.open_row("finding", n):
            st.query_params["finding"] = finding.public_id
            st.rerun()


def _findings_table(shown: list[FindingOut]) -> None:
    st.dataframe(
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
        key="prism-findings-table",
    )


def finding_code(finding: FindingOut, audit: AuditOut) -> None:
    """The middle pane: the finding, the committed lines, and how to fix it."""
    with st.container(key="prism-ident-finding"):
        with st.container(key="prism-title-finding"):
            st.text(finding.title)
        with st.container(horizontal=True, vertical_alignment="center"):
            ui.severity_tag(finding.severity)
            st.text(
                f"{finding.public_id} · {finding.cwe or 'no CWE'} · "
                f"{category_label(finding.category)} · "
                f"{finding.confidence.lower()} scanner confidence"
            )
    _evidence(finding, audit)
    fix, output = st.tabs(("How to fix", "Scanner output"))
    with fix:
        entry = GUIDANCE.get(finding.category)
        ui.section("About this kind of finding")
        if entry is None:
            st.caption("PRISM has no written guidance for this category.")
        else:
            ui.guidance_risk(entry)
            ui.section("How it is usually fixed")
            ui.guidance_steps(entry)
            st.caption(
                "General guidance written by PRISM for this category. It was not generated for, "
                "or tested against, this code."
            )
    with output:
        ui.section("What the scanners said", "A claim, not a verdict. Shown as plain text.")
        st.caption("Rules that reported it")
        st.code("\n".join(finding.sources), language=None)
        st.caption("Messages")
        for message in finding.messages:
            st.text(f"• {message}")


def finding_ruling(finding: FindingOut) -> None:
    """The right pane: the verdict first, then every step that led to it."""
    ui.verdict_plate(finding.status)
    ui.section("Why this verdict")
    st.text(finding.status_explanation or finding.status_reason)
    ui.section("How it was decided")
    tools = {source.split(":", 1)[0] for source in finding.sources}
    ui.decision_trail(len(tools), finding.rule_trace, finding.status)
    _checked(finding)
    with st.expander("Rule trace, as recorded"):
        st.code(" > ".join(finding.rule_trace), language=None, wrap_lines=True)


RATINGS = {"Correct": "CORRECT", "Wrong": "INCORRECT", "Not sure": "UNSURE"}


def _feedback(client: PrismApi, me: MeResponse, audit: AuditOut, finding: FindingOut) -> None:
    """One person's opinion. It measures PRISM; it never changes the verdict."""
    if get_ui_settings().demo_mode:
        return
    ui.section("Is this finding right?", "Your answer measures PRISM. The verdict stays as it is.")
    labels = {value: label for label, value in RATINGS.items()}
    current = labels.get(finding.my_feedback or "")
    choice = st.segmented_control(
        "Your rating",
        tuple(RATINGS),
        default=current,
        key=f"prism-rate-{audit.id}-{finding.public_id}",
        label_visibility="collapsed",
    )
    if choice is None or choice == current:
        return
    try:
        client.rate_finding(uuid.UUID(audit.id), finding.public_id, RATINGS[choice], me.csrf_token)
    except ApiError as exc:
        ui.notice("Your rating was not saved", exc.detail or exc.title, "warn")
        return
    st.caption("Saved.")


def _evidence(finding: FindingOut, audit: AuditOut) -> None:
    ui.section("Evidence", "Read from the audited commit. Flagged lines are marked with >.")
    evidence = finding.evidence
    if not (evidence.valid and evidence.lines):
        ui.notice(
            "Evidence check failed",
            "The reported location does not match the audited commit.",
            "danger",
        )
        st.text(evidence.error or "unknown")
        return
    marked = [evidence.start_line <= n <= evidence.end_line for n, _ in evidence.lines]
    with st.container(key="prism-evidence"):
        with st.container(key="prism-evidence-head", horizontal=True):
            end = f"-{finding.end_line}" if finding.end_line != finding.start_line else ""
            st.text(f"{finding.path}:{finding.start_line}{end}", width="stretch")
            st.text(f"head {audit.head_sha[:12]}")
        if any(marked):
            ui.evidence_band(marked.index(True), sum(marked))
        suffix = finding.path[finding.path.rfind(".") :] if "." in finding.path else ""
        # Line numbers are part of the text, so they always match the audited file.
        st.code(
            "\n".join(
                f"{'>' if hit else ' '} {n:>4}  {text}"
                for hit, (n, text) in zip(marked, evidence.lines, strict=True)
            ),
            language=LANGUAGES.get(suffix),
        )


def _checked(finding: FindingOut) -> None:
    valid = finding.evidence.valid
    tools = {source.split(":", 1)[0] for source in finding.sources}
    ui.section("What was checked")
    ui.checks(
        (
            "Location matches the audited commit",
            "Valid" if valid else "Failed",
            "ok" if valid else "danger",
        ),
        (
            "On a line this pull request added",
            "Yes" if finding.introduced else "No, it was there before",
            "info" if finding.introduced else "neutral",
        ),
        (
            "Reported by more than one scanner",
            f"Yes, {len(tools)} scanners" if len(tools) > 1 else "No, one scanner",
            "info" if len(tools) > 1 else "neutral",
        ),
        ("Independent AI verifier", "Not run: no AI model is connected", "neutral"),
    )


# --- Export ---------------------------------------------------------------------------------


def export_view(client: PrismApi) -> None:
    ui.page_header("Export", "JSON and Markdown reports generated from this review.")
    audit_id = _audit_id(client)
    if audit_id is None:
        _no_review_yet()
        return
    audit = client.audit(audit_id)
    if audit.status not in ("COMPLETED", "PARTIAL"):
        ui.empty_state("Nothing to export yet", "The report exists once the review finishes.")
        return
    report_json = client.report_file(audit_id, "json")
    report_md = client.report_file(audit_id, "md")
    with st.container(key="prism-panel-cover"):
        _identity(audit)
        ui.verdict_bar(audit.counts)
        ui.facts(
            ("Base commit", audit.base_sha),
            ("Head commit", audit.head_sha),
            (
                "Coverage",
                "Incomplete: see the report"
                if audit.is_partial
                else "All stages ran; limits in report",
            ),
            ("Scanner step", SCANNER_MODES.get(audit.scanner_mode or "", "unknown")),
            ("AI verifier", "Not run: no AI model is connected"),
            ("Finished", _when(audit.finished_at)),
        )
    a, b = st.columns(2, gap="medium")
    with a, st.container(key="prism-panel-json"):
        ui.section("JSON", "For tools: every finding, event, scanner run and limit.")
        _file_facts(report_json)
        st.download_button(
            "Download JSON",
            report_json,
            file_name=f"prism-{audit_id}.json",
            mime="application/json",
            width="stretch",
            icon=":material/download:",
        )
    with b, st.container(key="prism-panel-markdown"):
        ui.section("Markdown", "For people: summary, evidence, reasons and limits.")
        _file_facts(report_md)
        st.download_button(
            "Download Markdown",
            report_md,
            file_name=f"prism-{audit_id}.md",
            mime="text/markdown",
            width="stretch",
            icon=":material/download:",
        )
    ui.section("Report preview", "The Markdown file as source text. It is not rendered here.")
    st.code(
        report_md.decode("utf-8", errors="replace"),
        language="markdown",
        height=560,
        wrap_lines=True,
    )


def _file_facts(content: bytes) -> None:
    ui.facts(
        ("Size", f"{len(content) / 1024:.1f} KB"),
        ("SHA-256", hashlib.sha256(content).hexdigest()),
    )


# --- Dashboard ------------------------------------------------------------------------------

ACTIVITY_DAYS = 14
AUDIT_PAGE = 50  # the API lists at most this many reviews
QUEUE_LENGTH = 5
ENDINGS: tuple[tuple[str, frozenset[str], ui.Tone], ...] = (
    ("completed", frozenset({"COMPLETED"}), "ok"),
    ("with gaps", frozenset({"PARTIAL"}), "warn"),
    ("failed", frozenset({"FAILED"}), "danger"),
    ("in progress", frozenset({"QUEUED", "RUNNING"}), "info"),
    ("cancelled", frozenset({"CANCELLED"}), "neutral"),
)


def dashboard_view(client: PrismApi) -> None:
    demo_mode = get_ui_settings().demo_mode
    audits = client.audits().items
    finished = [a for a in audits if a.status in ("COMPLETED", "PARTIAL")]
    with st.container(key="prism-pagehead", horizontal=True, vertical_alignment="bottom"):
        if demo_mode:
            ui.page_header("Security overview", "Reviews started in this browser session.")
        else:
            ui.page_header(
                "Security overview", "Reviews in the repositories you can read on GitHub."
            )
        if finished:
            if demo_mode:
                if st.button("Start another review", icon=":material/add:"):
                    _go(view="sample")
            elif st.button("Review another pull request", icon=":material/add:"):
                _go()
    get_started(client, audits)
    _board(audits, finished)
    if not audits:
        _no_review_yet()
    if finished:
        _latest_review(finished[0], client.findings(uuid.UUID(finished[0].id)).items)
    if audits:
        with st.container(key="prism-split-activity"):
            left, right = st.columns([4, 8], gap="medium")
        with left, st.container(key="prism-panel-activity"):
            _activity(audits)
        with right, st.container(key="prism-panel-reviews"):
            _recent_reviews(audits)
    if not audits:
        with st.container(key="prism-panel-scanners"):
            _scanners(client, None)
        return
    with st.container(key="prism-split-estate"):
        left, right = st.columns([8, 4], gap="medium")
    with left, st.container(key="prism-panel-scanners"):
        _scanners(client, finished[0] if finished else None)
    with right, st.container(key="prism-panel-repositories"):
        _reviewed_repositories(audits)


def _board(audits: list[AuditOut], finished: list[AuditOut]) -> None:
    """Every verdict of every finished review, as one refraction. Before a review has finished
    the board stays dark and says why, instead of showing zeros."""
    totals = {status: sum(a.counts.get(status, 0) for a in finished) for status in DISPLAY_ORDER}
    with st.container(key="prism-board"):
        if finished:
            ui.board_title(sum(totals.values()), len(finished), len(audits))
        else:
            ui.board_pending("no review has finished yet" if audits else "no review has run yet")
        ui.spectrum(totals, "lit" if finished else "dark")


def _latest_review(audit: AuditOut, findings: list[FindingOut]) -> None:
    open_items = [f for f in findings if f.status != "REJECTED"]
    with st.container(key="prism-split-dashboard"):
        left, right = st.columns([8, 4], gap="medium")
    with left, st.container(key="prism-panel-latest"):
        with st.container(key="prism-panelhead", horizontal=True, vertical_alignment="center"):
            with st.container(key="prism-panelhead-text"):
                ui.section("Look at these first", "Open findings of the latest review.")
                st.text(f"{audit.repository} #{audit.pr_number} · {audit.pr_title}")
            if audit.source == "FIXTURE":
                ui.badges(("Fixture", "warn"), inline=True)
            if st.button("Investigate findings", type="primary"):
                _go(view="findings", audit=audit.id)
        if open_items:
            _queue(audit, open_items)
        else:
            st.caption("No open findings. This is not a statement that the code is secure.")
    with right, st.container(key="prism-panel-severity"):
        ui.section("Highest open severity", "Assigned by the scanners, before verdicts.")
        ui.exposure([f.severity for f in open_items], len(findings))
        ui.severity_bars(Counter(f.severity for f in findings))


def _queue(audit: AuditOut, open_items: list[FindingOut]) -> None:
    """A table to work from: confirmed first, then by severity, then the API's order."""
    ranked = sorted(open_items, key=_weight)[:QUEUE_LENGTH]
    with st.container(key="prism-grid-queue"):
        ui.columns_head("Finding", "Location", "Severity", "Verdict")
        for n, finding in enumerate(ranked, start=1):
            with st.container(
                key=f"prism-row-queue-{n}", horizontal=True, vertical_alignment="center"
            ):
                st.text(finding.title)
                st.text(f"{finding.path}:{finding.start_line}")
                ui.severity_tag(finding.severity)
                ui.verdict_tag(finding.status)
                if ui.open_row("finding", n):
                    _go(view="findings", audit=audit.id, finding=finding.public_id)


def _activity(audits: list[AuditOut]) -> None:
    today = datetime.now(UTC).date()
    window = [today - timedelta(days=n) for n in reversed(range(ACTIVITY_DAYS))]
    ui.section(
        "Review activity",
        "Reviews started per day, last 14 days (UTC)."
        + (" Counts only the latest 50 reviews." if len(audits) >= AUDIT_PAGE else ""),
    )
    started: dict[date, Counter[str]] = {}
    for audit in audits:
        started.setdefault(audit.created_at.astimezone(UTC).date(), Counter())[audit.status] += 1
    ui.activity(
        [
            ui.Day(
                moment,
                tuple(
                    (name, sum(started.get(moment, Counter())[s] for s in states), tone)
                    for name, states, tone in ENDINGS
                ),
            )
            for moment in window
        ]
    )


def _reviewed_repositories(audits: list[AuditOut]) -> None:
    """Repositories with a review in this list, most recent first."""
    ui.section("Repositories reviewed", "Most recent first.")
    groups: dict[str, list[AuditOut]] = {}
    for audit in audits:
        groups.setdefault(audit.repository, []).append(audit)
    with st.container(key="prism-list-reviewed"):
        for n, (name, items) in enumerate(list(groups.items())[:QUEUE_LENGTH], start=1):
            with st.container(
                key=f"prism-row-reviewed-{n}", horizontal=True, vertical_alignment="center"
            ):
                with st.container(key=f"prism-cell-reviewed-{n}"):
                    st.text(name)
                    st.text(f"Last review {_when(items[0].created_at)}")
                ui.badges(
                    ("1 review" if len(items) == 1 else f"{len(items)} reviews", "neutral"),
                    inline=True,
                )


RUN_STATES: dict[str, tuple[str, ui.Tone]] = {
    "SUCCEEDED": ("Ran in the latest review", "ok"),
    "FAILED": ("Failed in the latest review", "danger"),
    "TIMED_OUT": ("Timed out in the latest review", "danger"),
}


def _scanners(client: PrismApi, latest: AuditOut | None) -> None:
    ui.section("Scanners", "Pinned versions, run in a container without network access.")
    runs: dict[str, tuple[str, ui.Tone]] = {}
    if latest is not None:
        for run in client.audit(uuid.UUID(latest.id)).scanners:
            state = RUN_STATES.get(run.status, ("Did not finish", "warn"))
            if latest.scanner_mode == "RECORDED" and run.status == "SUCCEEDED":
                state = ("Replayed from a recorded run", "info")
            runs[run.tool] = state
    ui.scanner_tiles(runs)
    with st.expander("Versions and checks"):
        st.dataframe(SCANNER_PLAN, hide_index=True, width="stretch")


def _recent_reviews(audits: list[AuditOut]) -> None:
    ui.section("Recent reviews", "Newest first.")
    with st.container(key="prism-list-reviews"):
        for n, audit in enumerate(audits, start=1):
            with st.container(
                key=f"prism-row-review-{n}", horizontal=True, vertical_alignment="center"
            ):
                with st.container(key=f"prism-cell-review-{n}"):
                    st.text(audit.pr_title)
                    st.text(f"{audit.repository} #{audit.pr_number} · {_when(audit.created_at)}")
                tags: list[tuple[str, ui.Tone]] = [
                    (audit.status.capitalize(), STATUS_TONES.get(audit.status, "neutral"))
                ]
                if audit.status in ("COMPLETED", "PARTIAL"):
                    tags.append((f"{sum(audit.counts.values())} findings", "neutral"))
                if audit.source == "FIXTURE":
                    tags.append(("Fixture", "warn"))
                ui.badges(*tags, inline=True)
                if ui.open_row("review", n):
                    _go(view="review", audit=audit.id)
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
    with st.expander("Table view"):
        st.dataframe(table, hide_index=True, width="stretch")
