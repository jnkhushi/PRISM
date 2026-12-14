"""Reusable Obsidian Signal components.

Every component builds HTML from PRISM-controlled values only (fixed labels, numbers, enum
states). Each value is still passed through ``html.escape`` as defence in depth. Text that came
from GitHub or a scanner (titles, file names, logins, messages) must not be passed here: show it
with ``st.text``, ``st.code`` or ``st.dataframe`` instead (NFR-SEC-9).

``open_row`` is the one widget: an invisible button stretched over a list row, so the row's text
can stay in plain-text elements while the whole row is clickable and keyboard-focusable.
"""

from dataclasses import dataclass
from html import escape
from typing import Literal

import streamlit as st

from prism_ui.guidance import Guidance
from prism_ui.verdicts import DISPLAY_ORDER, VERDICTS, present

Tone = Literal["ok", "warn", "danger", "info", "neutral"]

# One icon per tone, so state is never conveyed by colour alone.
TONE_ICONS: dict[Tone, str] = {
    "ok": "✓",
    "warn": "!",
    "danger": "✕",
    "info": "◆",
    "neutral": "○",
}
# The empty part of a coverage bar: its own icon, never shared with a covered segment.
NOT_COVERED_ICON = "◌"


def _e(value: object) -> str:
    return escape(str(value), quote=True)


def badge_html(label: str, tone: Tone) -> str:
    return (
        f'<span class="prism-badge prism-tone-{tone}" role="status">'
        f'<span class="prism-icon" aria-hidden="true">{TONE_ICONS[tone]}</span>{_e(label)}</span>'
    )


def badges(*items: tuple[str, Tone], inline: bool = False) -> None:
    st.html(
        '<div class="prism-badges">'
        + "".join(badge_html(label, tone) for label, tone in items)
        + "</div>",
        width="content" if inline else "stretch",
    )


@dataclass(frozen=True)
class Metric:
    """A labelled number. ``None`` is shown as unavailable, with the reason, never as zero."""

    label: str
    value: int | str | None
    hint: str | None = None
    unavailable_reason: str | None = None


def _metric_html(metric: Metric) -> str:
    hint = metric.hint
    if metric.value is None:
        shown = '<div class="prism-stat-value is-unavailable">—</div>'
        hint = f"Unavailable: {metric.unavailable_reason or 'no data'}"
    else:
        value = f"{metric.value:,}" if isinstance(metric.value, int) else metric.value
        shown = f'<div class="prism-stat-value">{_e(value)}</div>'
    hint_html = f'<div class="prism-stat-hint">{_e(hint)}</div>' if hint else ""
    return (
        f'<div class="prism-metric"><div class="prism-stat-label">{_e(metric.label)}</div>'
        f"{shown}{hint_html}</div>"
    )


def metrics(*items: Metric) -> None:
    st.html('<div class="prism-metrics">' + "".join(_metric_html(m) for m in items) + "</div>")


@dataclass(frozen=True)
class Segment:
    label: str
    count: int
    tone: Tone


def coverage_bar(segments: list[Segment], *, total: int, caption: str | None = None) -> None:
    """A proportional bar. Segments that don't add up to ``total`` leave a visible gap,
    labelled as not covered, so missing data is never hidden."""
    total = max(total, 0)
    covered = sum(max(s.count, 0) for s in segments)
    parts = []
    legend = []
    for segment in segments:
        if segment.count <= 0:
            continue
        width = 100 * segment.count / total if total else 0
        parts.append(
            f'<div class="prism-coverage-seg prism-tone-{segment.tone}" '
            f'style="width:{width:.2f}%"></div>'
        )
        legend.append(
            f"<span><i>{TONE_ICONS[segment.tone]}</i>{_e(segment.label)} "
            f"<b>{segment.count}</b></span>"
        )
    gap = total - covered
    if gap > 0:
        legend.append(f"<span><i>{NOT_COVERED_ICON}</i>Not covered <b>{gap}</b></span>")
    cap = f'<div class="prism-stat-hint">{_e(caption)}</div>' if caption else ""
    st.html(
        f'<div class="prism-coverage" role="img" aria-label="{_e(_aria(segments, total, gap))}">'
        f'<div class="prism-coverage-track">{"".join(parts)}</div>'
        f'<div class="prism-coverage-legend">{"".join(legend)}</div>{cap}</div>'
    )


def _aria(segments: list[Segment], total: int, gap: int) -> str:
    described = ", ".join(f"{s.label}: {s.count}" for s in segments if s.count > 0)
    if gap > 0:
        described = f"{described}, Not covered: {gap}" if described else f"Not covered: {gap}"
    return f"{described}; total {total}"


def verdict_bar(counts: dict[str, int]) -> None:
    """Findings by verdict: proportional segments, every count also written out."""
    total = sum(max(counts.get(status, 0), 0) for status in DISPLAY_ORDER)
    parts = []
    legend = []
    described = []
    for status in DISPLAY_ORDER:
        style = VERDICTS[status]
        count = max(counts.get(status, 0), 0)
        if count:
            width = 100 * count / total
            parts.append(
                f'<div class="prism-coverage-seg is-verdict prism-verdict-{style.css}" '
                f'style="width:{width:.2f}%"></div>'
            )
        legend.append(
            f'<span><i class="prism-verdict-{style.css}">{_e(style.icon)}</i>'
            f"{_e(style.label)} <b>{_e(count)}</b></span>"
        )
        described.append(f"{style.label}: {count}")
    st.html(
        f'<div class="prism-coverage" role="img" aria-label="{_e(", ".join(described))}">'
        f'<div class="prism-coverage-track">{"".join(parts)}</div>'
        f'<div class="prism-coverage-legend">{"".join(legend)}</div></div>'
    )


SEVERITIES: tuple[str, ...] = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
SEVERITY_LEVELS = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}


def severity_html(severity: str) -> str:
    """Signal bars plus the word. An unknown severity lights no bar and keeps its own name."""
    level = SEVERITY_LEVELS.get(severity, 0)
    rows = "".join('<u class="is-on"></u>' if n < level else "<u></u>" for n in range(4))
    css = severity.lower() if level else "unknown"
    return (
        f'<span class="prism-sev is-{_e(css)}"><i aria-hidden="true">{rows}</i>'
        f"{_e(severity.capitalize())}</span>"
    )


def severity_bars(counts: dict[str, int]) -> None:
    """Findings per severity level. Levels with none keep their row, so the scale is constant."""
    known = {level: counts.get(level, 0) for level in SEVERITIES}
    other = sum(counts.values()) - sum(known.values())
    if other:
        known["OTHER"] = other
    top = max(known.values(), default=0)
    rows = "".join(
        severity_html(level)
        + f'<div><div style="width:{_e(round(100 * n / top) if top else 0)}%"></div></div>'
        + f"<b>{_e(n)}</b>"
        for level, n in known.items()
    )
    st.html(f'<div class="prism-bars">{rows}</div>')


def finding_tags(severity: str, status: str, *, inline: bool = True) -> None:
    st.html(
        '<div class="prism-badges">'
        + severity_html(severity)
        + verdict_badge_html(status)
        + "</div>",
        width="content" if inline else "stretch",
    )


def page_header(title: str, subtitle: str | None = None) -> None:
    sub = f"<p>{_e(subtitle)}</p>" if subtitle else ""
    st.html(f'<div class="prism-page"><h1>{_e(title)}</h1>{sub}</div>')


def section(title: str, subtitle: str | None = None) -> None:
    sub = f"<p>{_e(subtitle)}</p>" if subtitle else ""
    st.html(f'<div class="prism-section"><h2>{_e(title)}</h2>{sub}</div>')


def notice(title: str, body: str, tone: Tone = "info") -> None:
    st.html(
        f'<div class="prism-notice prism-tone-{tone}" role="note">'
        f'<i aria-hidden="true">{TONE_ICONS[tone]}</i>'
        f"<strong>{_e(title)}</strong><span>{_e(body)}</span></div>"
    )


def empty_state(title: str, body: str) -> None:
    st.html(
        '<div class="prism-empty" role="note"><div class="prism-mark" aria-hidden="true"></div>'
        f"<strong>{_e(title)}</strong><span>{_e(body)}</span></div>"
    )


def facts(*pairs: tuple[str, object]) -> None:
    """A definition list for PRISM's own values (versions, modes, sizes, hashes)."""
    rows = "".join(f"<dt>{_e(name)}</dt><dd>{_e(value)}</dd>" for name, value in pairs)
    st.html(f'<dl class="prism-kv">{rows}</dl>')


def table(headers: tuple[str, ...], body: tuple[tuple[str, ...], ...]) -> None:
    """A reference table of PRISM's own constant text."""
    items = "".join(f'<th scope="col">{_e(h)}</th>' for h in headers)
    rows = "".join(
        "<tr>" + "".join(f"<td>{_e(cell)}</td>" for cell in line) + "</tr>" for line in body
    )
    st.html(
        f'<div class="prism-table-wrap"><table class="prism-table"><thead><tr>{items}</tr></thead>'
        f"<tbody>{rows}</tbody></table></div>"
    )


def open_row(kind: Literal["repository", "pull request", "review", "finding"], n: int) -> bool:
    """The invisible button covering row ``n``. Its name is what a screen reader announces."""
    return st.button(f"Open {kind} {n}", key=f"prism-open-{kind.replace(' ', '-')}-{n}")


BRAND = (
    '<div class="prism-brand"><div class="prism-mark" aria-hidden="true"></div>'
    '<div class="prism-wordmark">PRISM</div></div>'
)


def brand() -> None:
    st.html(BRAND)


def nav_group(label: str) -> None:
    st.html(f'<div class="prism-nav-group">{_e(label)}</div>')


def topbar() -> None:
    st.html('<div class="prism-topbar">' + BRAND + "</div>")


def hero() -> None:
    st.html(
        """
<div class="prism-hero">
  <h1><span>Models propose.</span><em>Code verifies.</em></h1>
  <p>PRISM reviews pull requests for security problems. Scanners report what looks wrong. Then
  fixed rules check each report against the exact lines of the commit and decide what it is
  worth. Nothing is confirmed without evidence.</p>
</div>
"""
    )


def prism_art() -> None:
    """The product in one picture: claims go in, four deterministic verdicts come out."""
    st.html(
        """
<div class="prism-art" role="img" aria-label="Claims from Bandit, Opengrep and Gitleaks, and
later from planned agents, enter PRISM. Evidence checks and fixed rules turn them into four
verdicts: confirmed, needs review, inconclusive, rejected.">
  <span class="is-in is-1">Bandit<small>Python</small></span>
  <span class="is-in is-2">Opengrep<small>PRISM rules</small></span>
  <span class="is-in is-3">Gitleaks<small>secrets</small></span>
  <span class="is-in is-4">Agents<small>planned</small></span>
  <span class="is-core">Evidence check + fixed rules</span>
  <span class="is-out is-1">CONFIRMED</span>
  <span class="is-out is-2">NEEDS_REVIEW</span>
  <span class="is-out is-3">INCONCLUSIVE</span>
  <span class="is-out is-4">REJECTED</span>
</div>
"""
    )


# The whole product flow. "Planned" steps are not built and say so.
FLOW: tuple[tuple[str, str, str], ...] = (
    ("Pull Request", "Pinned to one head commit, base and head trees compared.", "Sample PR today"),
    ("Security Scanners", "Three pinned tools in a container with no network.", "Working"),
    ("Investigation", "Agents look for what pattern rules miss.", "Planned"),
    ("Evidence Validation", "Every location checked against the audited lines.", "Working"),
    ("Deterministic Verdict", "Fixed rules set the status. No model votes.", "Working"),
    ("Review Report", "JSON and Markdown, with what was not checked.", "Working"),
)
FLOW_TONES: dict[str, Tone] = {"Working": "ok", "Planned": "neutral", "Sample PR today": "warn"}


def product_flow() -> None:
    steps = "".join(
        f'<li class="{_e("is-planned" if state == "Planned" else "is-live")}"><b>{_e(name)}</b>'
        f"<p>{_e(text)}</p>" + badge_html(state, FLOW_TONES[state]) + "</li>"
        for name, text, state in FLOW
    )
    st.html(f'<ol class="prism-flow" aria-label="From pull request to report">{steps}</ol>')


# What each part of a review guarantees, in the order the engine runs it (SYSTEM_ARCHITECTURE).
WORKFLOW: tuple[tuple[str, str], ...] = (
    ("Intake", "One pull request, one head commit. Every later step refers to that commit."),
    ("Manifest", "Changed files and lines are listed first, with limits and exclusions recorded."),
    (
        "Verify",
        "Reported locations must match real lines. Duplicates merge; failed checks are counted. "
        "An independent verifier agent is planned, not built.",
    ),
    ("Verdict", "Fixed rules set each status. Comments that try to silence a scanner are ignored."),
)


def workflow() -> None:
    steps = "".join(
        f'<li class="prism-step"><strong>{_e(name)}</strong><p>{_e(text)}</p></li>'
        for name, text in WORKFLOW
    )
    st.html(f'<ol class="prism-workflow" aria-label="Review workflow">{steps}</ol>')


PRINCIPLES: tuple[tuple[str, str], ...] = (
    (
        "Read-only",
        "PRISM asks GitHub only for read access. It never pushes, merges, publishes reviews or "
        "runs your code.",
    ),
    (
        "Evidence",
        "Nothing is confirmed unless it points to real lines in the pull request's head commit.",
    ),
    (
        "Coverage",
        'Skipped files, failed scanners and limits are shown. No findings never means "secure".',
    ),
)


def principles() -> None:
    steps = "".join(
        f'<li class="prism-step"><strong>{_e(name)}</strong><p>{_e(text)}</p></li>'
        for name, text in PRINCIPLES
    )
    st.html(
        '<div class="prism-section"><h2>What it holds to</h2></div>'
        f'<ul class="prism-workflow">{steps}</ul>'
    )


NOT_CLAIMED: tuple[str, ...] = (
    "Zero findings is not a statement that the code is secure.",
    "It does not run your code, your tests or any exploit.",
    "It does not merge, approve or publish reviews on GitHub by itself.",
    "A language model never sets a finding's final status.",
    "It does not send private code to an external model without your explicit opt-in.",
)


def not_claimed() -> None:
    items = "".join(f"<li>{_e(item)}</li>" for item in NOT_CLAIMED)
    st.html(
        '<div class="prism-section"><h2>What PRISM does not claim</h2></div>'
        f'<div class="prism-limits"><ul>{items}</ul></div>'
    )


def verdict_badge_html(engine_status: str) -> str:
    style, note = present(engine_status)
    title = f' title="{_e(note)}"' if note else ""
    return (
        f'<span class="prism-badge prism-verdict-{style.css}" role="status"{title}>'
        f'<span class="prism-icon" aria-hidden="true">{_e(style.icon)}</span>'
        f"{_e(style.label)}</span>"
    )


def verdict_badge(engine_status: str) -> None:
    st.html(f"<div>{verdict_badge_html(engine_status)}</div>")


def verdict_legend() -> None:
    rows = "".join(
        f'<div class="prism-legend-row">{verdict_badge_html(status)}'
        f"<span>{_e(VERDICTS[status].meaning)}</span></div>"
        for status in DISPLAY_ORDER
    )
    st.html(
        f'<div class="prism-section"><h2>Verdicts</h2></div><div class="prism-legend">{rows}</div>'
    )


StageState = Literal[
    "done", "running", "partial", "failed", "timed_out", "skipped", "pending", "unavailable"
]

STAGE_ICONS: dict[StageState, str] = {
    "done": "✓",
    "running": "◆",
    "partial": "◐",
    "failed": "✕",
    "timed_out": "⧗",
    "skipped": "–",
    "pending": "○",
    "unavailable": "◌",
}
STAGE_LABELS: dict[StageState, str] = {
    "done": "Done",
    "running": "Running",
    "partial": "Done with gaps",
    "failed": "Failed",
    "timed_out": "Timed out",
    "skipped": "Skipped",
    "pending": "Waiting",
    "unavailable": "Not available",
}
REVIEW_STAGES: tuple[str, ...] = (
    "Intake",
    "Manifest",
    "Scanners",
    "Evidence check",
    "Deduplication",
    "Verdicts",
    "Report",
)


STAGE_NOTES: dict[str, str] = {
    "Intake": "Pin the head commit",
    "Manifest": "List changed files and lines",
    "Scanners": "Bandit, Opengrep, Gitleaks",
    "Evidence check": "Match reports to real lines",
    "Deduplication": "Merge reports of one problem",
    "Verdicts": "Apply fixed rules",
    "Report": "Write JSON and Markdown",
}
FINISHED_STATES = frozenset({"done", "partial"})


def pipeline_stepper(
    states: list[tuple[str, StageState]], timings: dict[str, str] | None = None
) -> None:
    """Review stages with a text state each; colour is never the only signal.

    ``timings`` holds durations measured from the review's own events, keyed by stage name.
    """
    timings = timings or {}
    finished = sum(1 for _, state in states if state in FINISHED_STATES)
    width = 100 * finished / len(states) if states else 0
    st.html(
        f'<div class="prism-progress"><span>{_e(finished)} of {_e(len(states))} stages finished'
        f'</span><div><div style="width:{width:.0f}%"></div></div></div>'
    )
    items = "".join(
        f'<li class="prism-stage is-{state}"><span class="prism-icon" aria-hidden="true">'
        f"{STAGE_ICONS[state]}</span><strong>{_e(name)}</strong>"
        f"<span>{STAGE_LABELS[state]}</span>"
        f"<small>{_e(STAGE_NOTES.get(name, ''))}"
        f"{_e(' · ' + timings[name] if name in timings else '')}</small></li>"
        for name, state in states
    )
    st.html(f'<ol class="prism-pipeline" aria-label="Review progress">{items}</ol>')


def checks(*lines: tuple[str, str, Tone]) -> None:
    """What was established about a finding, and what was not."""
    items = "".join(
        f'<li><i class="prism-tone-{tone}" aria-hidden="true">{TONE_ICONS[tone]}</i>'
        f"<b>{_e(name)}</b><span>{_e(result)}</span></li>"
        for name, result, tone in lines
    )
    st.html(f'<ul class="prism-checks">{items}</ul>')


def guidance_risk(entry: Guidance) -> None:
    st.html(f'<div class="prism-guide"><p>{_e(entry.risk)}</p></div>')


def guidance_steps(entry: Guidance) -> None:
    items = "".join(f"<li>{_e(step)}</li>" for step in entry.steps)
    st.html(f'<div class="prism-guide"><ul>{items}</ul></div>')


EVIDENCE_LINE_PX = 22  # must match the evidence line-height in styles.css
EVIDENCE_PAD_PX = 12


def evidence_band(offset: int, count: int) -> None:
    """Tint ``count`` lines of the evidence block from ``offset``. The ">" marker and line
    numbers in the code text are the record; this only makes them quicker to find."""
    top = EVIDENCE_PAD_PX + offset * EVIDENCE_LINE_PX
    height = count * EVIDENCE_LINE_PX
    tint = "rgba(240, 181, 74, 0.11)"
    st.html(
        "<style>.st-key-prism-evidence pre { background-image: "
        f"linear-gradient(90deg, #F0B54A 2px, {_e(tint)} 2px) !important; "
        f"background-position: 0 {_e(top)}px !important; "
        f"background-size: 100% {_e(height)}px !important; }}</style>"
    )


def demo_banner() -> None:
    st.html(
        '<div class="prism-demo-banner" role="note"><strong>DEMO DATA</strong>'
        "<span>Fictional repositories and pull requests, not connected to GitHub. The labelled "
        "sample pull request is reviewed by the real engine; its scanner step is replayed from "
        "a recorded run.</span></div>"
    )
