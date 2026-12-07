"""Reusable Precision Noir components.

Every component builds HTML from PRISM-controlled values only (fixed labels, numbers, enum
states). Each value is still passed through ``html.escape`` as defence in depth. Text that came
from GitHub (titles, file names, logins) must not be passed here: show it with ``st.text`` or
``st.dataframe`` instead (NFR-SEC-9).

Phase 1 components: badge, stat card, coverage bar, section header, notice, top bar, hero.
The verdict badge, evidence viewer and pipeline stepper come with the phases that produce
verdicts, evidence and audit progress (P2–P6); their colour tokens already exist in styles.css.
"""

from dataclasses import dataclass
from html import escape
from typing import Literal

import streamlit as st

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
  <p>PRISM reviews GitHub pull requests with deterministic scanners and specialised agents,
  then checks every claimed finding against the actual source code. Unsupported or
  mislocated findings are rejected and counted, not shown as results.</p>
</div>
<div class="prism-principles">
  <div class="prism-card"><h3>Read-only by design</h3>
    <p>The GitHub App asks only for read access. PRISM never pushes, merges or runs your
    code.</p></div>
  <div class="prism-card"><h3>Evidence or nothing</h3>
    <p>Every finding must point to real lines in the pull request's head commit.</p></div>
  <div class="prism-card"><h3>Honest coverage</h3>
    <p>Skipped files, failed scanners and limits are shown. No findings never means
    "secure".</p></div>
</div>
"""
    )
