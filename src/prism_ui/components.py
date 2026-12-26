"""Reusable components of PRISM's design system (see docs/UI_NOTES.md).

Every component builds HTML from PRISM-controlled values only (fixed labels, numbers, enum
states). Each value is still passed through ``html.escape`` as defence in depth. Text that came
from GitHub or a scanner (titles, file names, logins, messages) must not be passed here: show it
with ``st.text``, ``st.code`` or ``st.dataframe`` instead (NFR-SEC-9).

``open_row`` is the one widget: an invisible button stretched over a list row, so the row's text
can stay in plain-text elements while the whole row is clickable and keyboard-focusable.

Motion is CSS only (static/styles.css): ``st.html`` runs no scripts. A component never animates
towards a value the page does not also state in text.
"""

from collections.abc import Collection
from dataclasses import dataclass
from datetime import date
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
REVIEW = "NEEDS_HUMAN_REVIEW"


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


COUNT_UP_LIMIT = 1000  # CSS counters have no thousands separator


def _count_html(value: int) -> str:
    """A number that counts up once. The real value is the text; CSS draws the rest over it."""
    if not 0 < value < COUNT_UP_LIMIT:
        return _e(f"{value:,}")
    return f'<span class="prism-count" style="--to:{_e(value)}">{_e(value)}</span>'


def _metric_html(metric: Metric) -> str:
    hint = metric.hint
    if metric.value is None:
        shown = '<div class="prism-stat-value is-unavailable">—</div>'
        hint = f"Unavailable: {metric.unavailable_reason or 'no data'}"
    else:
        items = _count_html(metric.value) if isinstance(metric.value, int) else _e(metric.value)
        shown = f'<div class="prism-stat-value">{items}</div>'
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


def meter(used: int, limit: int, what: str) -> None:
    """How much of an allowance is gone. It turns amber, then red, as it runs out."""
    share = min(used / limit, 1) if limit > 0 else 1
    tone: Tone = "danger" if share >= 1 else "warn" if share >= 0.8 else "info"
    width = 100 * share
    text = f"{used} of {limit} {what}"
    st.html(
        f'<div class="prism-coverage" role="img" aria-label="{_e(text)}">'
        '<div class="prism-coverage-track">'
        f'<div class="prism-coverage-seg prism-tone-{tone}" style="width:{width:.0f}%">'
        f'</div></div><div class="prism-coverage-legend"><span><i>{TONE_ICONS[tone]}</i>'
        f"{_e(text)}</span></div></div>"
    )


def _aria(segments: list[Segment], total: int, gap: int) -> str:
    described = ", ".join(f"{s.label}: {s.count}" for s in segments if s.count > 0)
    if gap > 0:
        described = f"{described}, Not covered: {gap}" if described else f"Not covered: {gap}"
    return f"{described}; total {total}"


def verdict_bar(counts: dict[str, int], caption: str | None = None) -> None:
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
    cap = f'<div class="prism-stat-hint">{_e(caption)}</div>' if caption else ""
    st.html(
        f'<div class="prism-coverage" role="img" aria-label="{_e(", ".join(described))}">'
        f'<div class="prism-coverage-track">{"".join(parts)}</div>'
        f'<div class="prism-coverage-legend">{"".join(legend)}</div>{cap}</div>'
    )


SpectrumState = Literal["lit", "fresh", "working", "dark"]
VERDICT_HINTS = {
    "VERIFIED": "The evidence holds",
    "NEEDS_HUMAN_REVIEW": "A person decides",
    "UNCERTAIN": "No proof either way",
    "REJECTED": "Evidence did not hold",
}


def _refraction_html(counts: dict[str, int], decided: bool) -> tuple[str, str]:
    """The drawing and the four columns under it. Each ray lands on its own column."""
    values = [max(counts.get(status, 0), 0) if decided else 0 for status in DISPLAY_ORDER]
    total = sum(values)
    rays, rows, start = [], [], -27.0
    for n, (status, count) in enumerate(zip(DISPLAY_ORDER, values, strict=True)):
        style = VERDICTS[status]
        share = count / total if total else 0
        # At the prism: 54 px split by share. At the bottom: centred on the column, as wide as
        # the share of findings that got this verdict.
        entry = 54 * share if total else 13.5
        middle, half = 12.5 + 25 * n, max(11.5 * share, 0.12)
        shape = (
            f"calc(50% + {start:.1f}px) 58%, calc(50% + {start + max(entry, 1):.1f}px) 58%, "
            f"{middle + half:.2f}% 100.0%, {middle - half:.2f}% 100.0%"
        )
        start += entry
        css = f"prism-verdict-{style.css}" + ("" if count else " is-empty")
        rays.append(
            f'<div class="prism-spec-ray {_e(css)}" '
            f'style="--i:{_e(n)};clip-path:polygon({_e(shape)})"></div>'
        )
        number = _count_html(count) if decided else "—"
        rows.append(
            f'<li class="{_e(css)}"><span>{_e(style.icon)} {_e(style.label)}</span>'
            f"<b>{''.join(number)}</b><small>{_e(VERDICT_HINTS[status])}</small></li>"
        )
    stage = (
        '<div class="prism-spec-stage" aria-hidden="true"><div class="prism-spec-beam"></div>'
        f'{"".join(rays)}<div class="prism-spec-glass"></div></div>'
    )
    columns = f'<ul class="prism-spec-out" aria-label="Findings by verdict">{"".join(rows)}</ul>'
    return stage, columns


def spectrum(counts: dict[str, int], state: SpectrumState = "lit") -> None:
    """PRISM's signature: one beam enters, and falls as four rays as wide as their counts.

    ``fresh`` plays the finishing light once, for a review that ended while the person watched.
    ``working`` is for a review that is running now. ``dark`` means nothing has been decided.
    """
    parts = _refraction_html(counts, state in ("lit", "fresh"))
    st.html(f'<div class="prism-spec is-{state}">{"".join(parts)}</div>')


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


def exposure(severities: Collection[str], total: int) -> None:
    """The highest severity among findings that were not rejected: a level, not a score.

    ``severities`` holds one entry per open finding. No number is made up to fill a dial: the
    needle has four places to point at, and rests on the left when nothing is open.
    """
    level = max((SEVERITY_LEVELS.get(s, 0) for s in severities), default=0)
    known = {value: name.capitalize() for name, value in SEVERITY_LEVELS.items()}
    title = known.get(level, "Unrated" if severities else "None open")
    turn = 45 * level - 112.5 if level else -90
    st.html(
        f'<div class="prism-gauge is-{_e(level)}" style="--turn:{_e(turn)}deg">'
        '<div class="prism-gauge-dial" aria-hidden="true"><div class="prism-gauge-arc"></div>'
        f'<div class="prism-gauge-needle"></div></div><strong>{_e(title)}</strong>'
        f"<span>Highest severity still open<br>{_e(len(severities))} of {_e(total)} findings open"
        "</span></div>"
    )


@dataclass(frozen=True)
class Day:
    """Reviews started on one day, by how they ended."""

    day: date
    parts: tuple[tuple[str, int, Tone], ...]


def activity(days: list[Day]) -> None:
    """One column per day, oldest first. Every column names its numbers on hover and focus."""
    top = max((sum(n for _, n, _ in d.parts) for d in days), default=0)
    columns = []
    for i, entry in enumerate(days):
        total = sum(n for _, n, _ in entry.parts)
        described = ", ".join(f"{n} {name}" for name, n, _ in entry.parts if n) or "no reviews"
        blocks = "".join(
            f'<div class="prism-tone-{tone}" style="height:{_e(round(92 * n / top))}px"></div>'
            for _, n, tone in entry.parts
            if n
        )
        items = (
            f'<div class="prism-day-stack">{"".join(blocks)}</div>'
            if total
            else '<div class="prism-day-none"></div>'
        )
        text = f"{entry.day.day} {entry.day:%b}: {described}"
        columns.append(
            f'<div class="prism-day" style="--i:{_e(i)}" tabindex="0" role="img" '
            f'aria-label="{_e(text)}">{items}<div class="prism-tip">{_e(text)}</div></div>'
        )
    sums: dict[tuple[str, Tone], int] = {}
    for entry in days:
        for name, n, tone in entry.parts:
            sums[(name, tone)] = sums.get((name, tone), 0) + n
    rows = "".join(
        f'<span><i class="prism-tone-{tone}">{TONE_ICONS[tone]}</i>{_e(name)} <b>{_e(n)}</b></span>'
        for (name, tone), n in sums.items()
        if n
    )
    first, last = days[0].day, days[-1].day
    st.html(
        f'<div class="prism-days">{"".join(columns)}</div><div class="prism-days-axis">'
        f"<span>{_e(first.day)} {_e(f'{first:%b}')}</span>"
        f"<span>{_e(last.day)} {_e(f'{last:%b}')}</span></div>"
        f'<div class="prism-coverage-legend">{rows}</div>'
    )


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
        '<div class="prism-empty" role="note"><div class="prism-empty-art" aria-hidden="true">'
        "</div>"
        f"<strong>{_e(title)}</strong><span>{_e(body)}</span></div>"
    )


def list_heading(label: str, count: int) -> None:
    st.html(f'<div class="prism-listhead"><b>{_e(label)}</b><span>{_e(count)}</span></div>')


def columns_head(*names: str) -> None:
    items = "".join(f"<span>{_e(name)}</span>" for name in names)
    st.html(f'<div class="prism-cols" aria-hidden="true">{items}</div>')


def board_title(findings: int, finished: int, reviews: int) -> None:
    """The size of the evidence behind the board, in one line."""
    st.html(
        f'<div class="prism-boardhead"><strong>{"".join(_count_html(findings))}</strong>'
        f"<span>{_e('finding' if findings == 1 else 'findings')} decided<br>"
        f"{_e(finished)} finished of {_e(reviews)} started</span></div>"
    )


def board_pending(reason: str) -> None:
    st.html(
        '<div class="prism-boardhead is-dark"><strong>—</strong>'
        f"<span>Unavailable:<br>{_e(reason)}</span></div>"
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


def verdict_tag(status: str) -> None:
    st.html(verdict_badge_html(status), width="content")


def severity_tag(severity: str) -> None:
    st.html(severity_html(severity), width="content")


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


def tagline() -> None:
    st.html('<div class="prism-tagline">Pull request security for Python</div>', width="content")


def hero() -> None:
    st.html(
        """
<div class="prism-hero">
  <h1>Security review that <em>shows its evidence</em></h1>
  <p>Scanners report what looks wrong in a pull request. PRISM checks every report against the
  exact lines of the commit, and fixed rules decide what it is worth.</p>
</div>
"""
    )


# The labelled sample pull request, as the engine reports it. tests/test_ui_showcase.py runs the
# engine and fails when anything here differs from its answer.
SHOWCASE: tuple[tuple[str, str, str, str], ...] = (
    ("Possible hard-coded secret", "refunds/settings.py:4", "HIGH", "VERIFIED"),
    ("SQL query built with string formatting", "refunds/service.py:12", "HIGH", REVIEW),
    ("Shell command built from runtime input", "refunds/service.py:18", "HIGH", REVIEW),
    ("Shell command built from runtime input", "refunds/service.py:23", "HIGH", REVIEW),
    ("Weak cryptographic hash", "refunds/service.py:27", "HIGH", REVIEW),
    ("Unsafe deserialisation", "refunds/db.py:8", "MEDIUM", "UNCERTAIN"),
    ("Import of the subprocess module", "refunds/service.py:4", "LOW", "UNCERTAIN"),
    ("Import of the pickle module", "refunds/db.py:3", "LOW", "UNCERTAIN"),
)
SHOWCASE_OPEN = 1  # the row whose evidence is shown
SHOWCASE_CODE: tuple[tuple[int, str, bool], ...] = (
    (11, "def export_refunds(cursor, customer: str) -> list:", False),
    (12, "    query = \"SELECT id, amount FROM refunds WHERE customer = '%s'\" % customer", True),
    (13, "    cursor.execute(query)", True),
    (14, "    return cursor.fetchall()", False),
)


def showcase() -> None:
    """A real result under the headline: light falls through the prism onto its four verdicts."""
    counts: dict[str, int] = {}
    for *_, status in SHOWCASE:
        counts[status] = counts.get(status, 0) + 1
    rows = "".join(
        f'<li class="{_e("is-open" if n == SHOWCASE_OPEN else "")}"><b>{_e(name)}</b>'
        f"<code>{_e(place)}</code>" + severity_html(severity) + verdict_badge_html(status) + "</li>"
        for n, (name, place, severity, status) in enumerate(SHOWCASE)
    )
    items = "".join(
        f'<div class="{_e("is-hit" if hit else "")}"><i>{_e(number)}</i>{_e(text)}</div>'
        for number, text, hit in SHOWCASE_CODE
    )
    name, place, _, status = SHOWCASE[SHOWCASE_OPEN]
    parts = _refraction_html(counts, True)
    st.html(
        f'<div class="prism-spec prism-show is-lit">{"".join(parts)}'
        '<div class="prism-show-bar"><b>Add refund export, archiving and API settings</b>'
        "<span>PRISM's own sample pull request, reviewed by the real engine</span></div>"
        f'<div class="prism-show-body"><ul>{rows}</ul><div class="prism-show-detail">'
        f"<h3>{_e(name)}</h3>" + _plate_html(status) + f"<code>{_e(place)}</code>"
        f'<pre aria-label="The reported lines">{items}</pre>'
        "<p>The lines exist in the commit and this change added them. No independent verifier "
        "ran, so a person decides.</p></div></div></div>"
    )


# The whole product flow. "Planned" steps are not built and say so.
FLOW: tuple[tuple[str, str, str, str], ...] = (
    (
        "Pull Request",
        "commit",
        "Pinned to one head commit, base and head trees compared.",
        "Working",
    ),
    ("Security Scanners", "radar", "Three pinned tools in a container with no network.", "Working"),
    ("Investigation", "travel_explore", "Agents look for what pattern rules miss.", "Planned"),
    (
        "Evidence Validation",
        "fact_check",
        "Every reported location is checked against the audited lines. A report that points at "
        "nothing real is rejected, and counted.",
        "Working",
    ),
    (
        "Deterministic Verdict",
        "gavel",
        "Fixed rules set the status. No model votes, and the same input gives the same verdict.",
        "Working",
    ),
    ("Review Report", "description", "JSON and Markdown, with what was not checked.", "Working"),
)
FLOW_TONES: dict[str, Tone] = {"Working": "ok", "Planned": "neutral"}


def product_flow() -> None:
    steps = "".join(
        f'<li class="{_e("is-planned" if state == "Planned" else "is-live")}">'
        f'<span class="prism-mi" aria-hidden="true">{_e(icon)}</span><b>{_e(name)}</b>'
        f"<p>{_e(text)}</p>" + badge_html(state, FLOW_TONES[state]) + "</li>"
        for name, icon, text, state in FLOW
    )
    st.html(
        '<div class="prism-band"><h2>From pull request to report</h2></div>'
        f'<ol class="prism-flow" aria-label="From pull request to report">{steps}</ol>'
    )


def closing() -> None:
    st.html('<div class="prism-closing"><span>Models propose.</span> <em>Code verifies.</em></div>')


# What each part of a review guarantees, in the order the engine runs it (SYSTEM_ARCHITECTURE).
WORKFLOW: tuple[tuple[str, str], ...] = (
    ("Intake", "One pull request, one head commit. Every later step refers to that commit."),
    ("Manifest", "Changed files and lines are listed first, with limits and exclusions recorded."),
    (
        "Verify",
        "Reported locations must match real lines. Duplicates merge; failed checks are counted. "
        "An independent AI verifier is planned; no AI model is connected.",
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
        f'<span class="prism-badge is-verdict prism-verdict-{style.css}" role="status"{title}>'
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
        '<div class="prism-section"><h2>Four verdicts, nothing in between</h2></div>'
        f'<div class="prism-legend">{rows}</div>'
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
    states: list[tuple[str, StageState]],
    timings: dict[str, str] | None = None,
    changed: Collection[str] = (),
) -> None:
    """Review stages with a text state each; colour is never the only signal.

    ``timings`` holds durations measured from the review's own events, keyed by stage name.
    ``changed`` names the stages whose state is new since the last refresh: only those move.
    """
    timings = timings or {}
    finished = sum(1 for _, state in states if state in FINISHED_STATES)
    width = 100 * finished / len(states) if states else 0
    st.html(
        f'<div class="prism-progress"><span>{_e(finished)} of {_e(len(states))} stages finished'
        f'</span><div><div style="width:{width:.0f}%"></div></div></div>'
    )
    moving = [name for name, _ in states if name in changed]
    items = "".join(
        f'<li class="prism-stage is-{state}{_e(" is-new" if name in changed else "")}" '
        f'style="--i:{_e(moving.index(name) if name in changed else 0)}">'
        '<span class="prism-icon" aria-hidden="true">'
        f"{STAGE_ICONS[state]}</span><strong>{_e(name)}</strong>"
        f"<span>{STAGE_LABELS[state]}</span>"
        f"<small>{_e(STAGE_NOTES.get(name, ''))}"
        f"{_e(' · ' + timings[name] if name in timings else '')}</small></li>"
        for name, state in states
    )
    st.html(f'<ol class="prism-pipeline" aria-label="Review progress">{items}</ol>')


# What scans, in fixed words. The API's tool names are only used to look an entry up.
TOOLS: tuple[tuple[str, str, str, str], ...] = (
    ("bandit", "Bandit", "code", "Known unsafe patterns in Python code"),
    ("opengrep", "Opengrep", "rule", "PRISM's own rules for request data and misuse"),
    ("gitleaks", "Gitleaks", "key", "Credentials in changed text files"),
    ("osv-scanner", "OSV-Scanner", "deployed_code", "Known problems in dependencies"),
)


def scanner_tiles(runs: dict[str, tuple[str, Tone]]) -> None:
    """The scanners. ``runs`` holds what the latest review recorded for each tool."""
    tiles = []
    for key, name, icon, text in TOOLS:
        planned = key == "osv-scanner"
        fallback: tuple[str, Tone] = (
            ("Planned, not built", "neutral") if planned else ("Not run yet", "neutral")
        )
        label, tone = runs.get(key, fallback)
        tiles.append(
            f'<div class="prism-tool{_e(" is-planned" if planned else "")}"><header>'
            f'<span class="prism-mi" aria-hidden="true">{_e(icon)}</span><b>{_e(name)}</b>'
            f"</header><p>{_e(text)}</p>" + badge_html(label, tone) + "</div>"
        )
    st.html(f'<div class="prism-tools">{"".join(tiles)}</div>')


def diffstat(additions: int, deletions: int, label: str | None = None) -> None:
    items = f"<span>{_e(label)}</span>" if label else ""
    st.html(
        f'<div class="prism-diffstat">{items}<b>+{_e(additions)}</b><b>−{_e(deletions)}</b></div>',
        width="content",
    )


def _plate_html(engine_status: str) -> str:
    style, note = present(engine_status)
    return (
        f'<div class="prism-plate prism-verdict-{style.css}" role="status">'
        f'<i aria-hidden="true"><span>{_e(style.icon)}</span></i>'
        f"<div><b>{_e(style.label)}</b><p>{_e(note or style.meaning)}</p></div>"
        "<small>Decided by<br>fixed rules</small></div>"
    )


def verdict_plate(engine_status: str) -> None:
    """The decision, louder than anything that explains it."""
    st.html(_plate_html(engine_status))


# The engine's rule trace, in words. Checked in order; a step without an entry is only shown
# raw, under "Scanner output", so nothing is guessed.
TRACE_STEPS: tuple[tuple[str, str, str, Tone], ...] = (
    ("evidence_gate:pass", "Evidence check", "The reported lines match the audited commit", "ok"),
    ("evidence_gate:fail", "Evidence check", "The reported lines do not match", "danger"),
    ("secret_matched_on_added_line", "Secret rule", "Found on a line this change added", "info"),
    ("verifier:not_run", "Independent AI verifier", "Not run: no AI model is connected", "neutral"),
    ("severity>=HIGH", "Severity rule", "High or critical: never dismissed automatically", "warn"),
)


def decision_trail(tools: int, trace: list[str], status: str) -> None:
    """How this verdict was reached: claims first, then the rules that ran, then the result."""
    source = "1 scanner reported it" if tools == 1 else f"{tools} scanners reported it"
    steps: list[tuple[str, str, Tone]] = [("Claim", source, "info")]
    for step in trace:
        for prefix, name, text, tone in TRACE_STEPS:
            if step.startswith(prefix):
                steps.append((name, text, tone))
                break
    items = "".join(
        f'<li><i class="prism-tone-{tone}" aria-hidden="true">{TONE_ICONS[tone]}</i>'
        f"<b>{_e(name)}</b>{_e(text)}</li>"
        for name, text, tone in steps
    )
    style, _ = present(status)
    st.html(
        f'<ol class="prism-trail" aria-label="How the verdict was reached">{items}'
        f'<li><i class="prism-verdict-{style.css}" aria-hidden="true">{_e(style.icon)}</i>'
        f"<b>Verdict</b>{_e(style.label)}</li></ol>"
    )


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
    tint = "rgba(183, 156, 255, 0.13)"
    st.html(
        "<style>.st-key-prism-evidence pre { background-image: "
        f"linear-gradient(90deg, #B79CFF 3px, {_e(tint)} 3px) !important; "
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
