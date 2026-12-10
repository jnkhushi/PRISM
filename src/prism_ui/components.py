"""Reusable Precision Noir components.

Every component builds HTML from PRISM-controlled values only (fixed labels, numbers, enum
states). Each value is still passed through ``html.escape`` as defence in depth. Text that came
from GitHub (titles, file names, logins) must not be passed here: show it with ``st.text`` or
``st.dataframe`` instead (NFR-SEC-9).

Phase 1 components: badge, stat card, coverage bar, section header, notice, top bar, hero.
Phase 2 slice: verdict badge and pipeline stepper (driven by real review events). Evidence is
shown with st.code in review_views.py, because it is repository text.
"""

from dataclasses import dataclass
from html import escape
from typing import Literal

import streamlit as st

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


def badges(*items: tuple[str, Tone]) -> None:
    st.html("<div>" + "".join(badge_html(label, tone) for label, tone in items) + "</div>")


def stat_card(
    label: str,
    value: int | str | None,
    *,
    hint: str | None = None,
    unavailable_reason: str | None = None,
) -> None:
    """A labelled number. ``None`` is shown as unavailable, with the reason, never as zero."""
    if value is None:
        shown = '<div class="prism-stat-value is-unavailable">—</div>'
        hint = f"Unavailable: {unavailable_reason or 'no data'}"
    else:
        shown = f'<div class="prism-stat-value">{_e(value)}</div>'
    hint_html = f'<div class="prism-stat-hint">{_e(hint)}</div>' if hint else ""
    st.html(
        f'<div class="prism-card"><div class="prism-stat-label">{_e(label)}</div>'
        f"{shown}{hint_html}</div>"
    )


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
            f"<span>{TONE_ICONS[segment.tone]} {_e(segment.label)} <b>{segment.count}</b></span>"
        )
    gap = total - covered
    if gap > 0:
        legend.append(f"<span>{NOT_COVERED_ICON} Not covered <b>{gap}</b></span>")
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


def section(title: str, subtitle: str | None = None) -> None:
    sub = f"<p>{_e(subtitle)}</p>" if subtitle else ""
    st.html(f'<div class="prism-section"><h2>{_e(title)}</h2>{sub}</div>')


def notice(title: str, body: str, tone: Tone = "info") -> None:
    st.html(
        f'<div class="prism-notice prism-tone-{tone}" role="note">'
        f"<strong>{TONE_ICONS[tone]} {_e(title)}</strong><span>{_e(body)}</span></div>"
    )


def topbar() -> None:
    st.html('<div class="prism-topbar"><div class="prism-wordmark">PRISM<span>.</span></div></div>')


def hero() -> None:
    st.html(
        """
<div class="prism-hero">
  <span class="prism-eyebrow">Pull request security review</span>
  <h1>Models propose.<br><em>Code verifies.</em></h1>
  <p>PRISM is an evidence-first review system for GitHub pull requests. Deterministic
  scanners and specialised agents propose findings; deterministic code then checks every
  claim against the exact commit under review and decides its status. Unsupported or
  mislocated findings are rejected and counted, never shown as results.</p>
</div>
"""
    )


# The planned review flow, in the order the engine runs it (SYSTEM_ARCHITECTURE).
WORKFLOW: tuple[tuple[str, str], ...] = (
    ("Intake", "Pick an authorised repository and pull request; PRISM pins the head commit."),
    ("Manifest", "Changed files, diff and Python AST context; limits and exclusions recorded."),
    (
        "Verify",
        "Scanners and agents propose; an independent verifier and evidence checks challenge.",
    ),
    ("Verdict", "Deterministic rules set each status. Models never decide the outcome."),
)


def workflow() -> None:
    steps = "".join(
        f'<li class="prism-step"><span class="prism-step-n">{n:02d}</span>'
        f"<strong>{_e(name)}</strong><p>{_e(text)}</p></li>"
        for n, (name, text) in enumerate(WORKFLOW, start=1)
    )
    st.html(f'<ol class="prism-workflow" aria-label="Review workflow">{steps}</ol>')


def principles() -> None:
    st.html(
        """
<div class="prism-principles">
  <div class="prism-card"><h3>Read-only by design</h3>
    <p>The GitHub App asks only for read access. PRISM never pushes, merges, publishes
    reviews or runs your code.</p></div>
  <div class="prism-card"><h3>Evidence or nothing</h3>
    <p>Every finding must point to real lines in the pull request's head commit.</p></div>
  <div class="prism-card"><h3>Honest coverage</h3>
    <p>Skipped files, failed scanners and limits are shown. No findings never means
    "secure".</p></div>
</div>
"""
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
        '<div class="prism-card prism-limits"><h3>What PRISM does not claim</h3>'
        f"<ul>{items}</ul></div>"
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
    st.html(f'<div class="prism-card prism-legend"><h3>Verdicts</h3>{rows}</div>')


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


def pipeline_stepper(states: list[tuple[str, StageState]]) -> None:
    """Review stages with a text state each; colour is never the only signal."""
    items = "".join(
        f'<li class="prism-stage is-{state}"><span class="prism-icon" aria-hidden="true">'
        f"{STAGE_ICONS[state]}</span><strong>{_e(name)}</strong>"
        f"<span>{STAGE_LABELS[state]}</span></li>"
        for name, state in states
    )
    st.html(f'<ol class="prism-pipeline" aria-label="Review progress">{items}</ol>')


def demo_banner() -> None:
    st.html(
        '<div class="prism-demo-banner" role="note"><strong>DEMO DATA</strong>'
        "<span>Fictional repositories and pull requests, not connected to GitHub. The labelled "
        "sample pull request is reviewed by the real engine; its scanner step is replayed from "
        "a recorded run.</span></div>"
    )
