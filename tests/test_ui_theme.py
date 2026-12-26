"""Obsidian Signal colour tokens meet WCAG 2.2 AA, computed from styles.css itself.

Translucent layers are composited the way the browser paints them, so the check uses the
real (lightest) backgrounds text sits on, not just the page colour.
"""

import re
from pathlib import Path

import pytest

CSS = (
    Path(__file__).resolve().parents[1] / "src" / "prism_ui" / "static" / "styles.css"
).read_text(encoding="utf-8")
CONFIG = (Path(__file__).resolve().parents[1] / ".streamlit" / "config.toml").read_text(
    encoding="utf-8"
)

RGB = tuple[float, float, float]


def _tokens() -> dict[str, str]:
    return dict(re.findall(r"--prism-([a-z0-9-]+):\s*([^;]+);", CSS))


TOKENS = _tokens()


def _color(name: str) -> tuple[RGB, float]:
    value = TOKENS[name].strip()
    if match := re.fullmatch(r"#([0-9A-Fa-f]{6})", value):
        h = match.group(1)
        return (int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16)), 1.0
    if match := re.fullmatch(r"rgba\((\d+),\s*(\d+),\s*(\d+),\s*([\d.]+)\)", value):
        r, g, b, a = match.groups()
        return (int(r), int(g), int(b)), float(a)
    raise AssertionError(f"unsupported colour for --prism-{name}: {value}")


def _over(top: RGB, alpha: float, below: RGB) -> RGB:
    return (
        top[0] * alpha + below[0] * (1 - alpha),
        top[1] * alpha + below[1] * (1 - alpha),
        top[2] * alpha + below[2] * (1 - alpha),
    )


def _layer(name: str, below: RGB) -> RGB:
    rgb, alpha = _color(name)
    return _over(rgb, alpha, below)


def _luminance(rgb: RGB) -> float:
    def channel(c: float) -> float:
        c /= 255
        return c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4

    r, g, b = (channel(c) for c in rgb)
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def contrast(a: RGB, b: RGB) -> float:
    high, low = sorted((_luminance(a), _luminance(b)), reverse=True)
    return (high + 0.05) / (low + 0.05)


def _solid(name: str) -> RGB:
    rgb, alpha = _color(name)
    assert alpha == 1.0, f"--prism-{name} must be opaque"
    return rgb


BG = _solid("bg")
ELEVATED = _solid("bg-elevated")
# The page background at the brightest point of its top glow (see .stApp in styles.css).
PAGE_LIGHTEST = _over((132, 87, 240), 0.20, BG)
BACKGROUNDS = {
    "page": PAGE_LIGHTEST,
    "elevated": ELEVATED,
    "code": _solid("code-bg"),
    "card": _layer("surface", ELEVATED),
    "card-hover": _layer("surface-hover", ELEVATED),
}
ACCENT_SOFT = _layer("accent-soft", PAGE_LIGHTEST)  # selected rows, active nav item

TEXT_TOKENS = [
    "text",
    "text-muted",
    "text-subtle",
    "accent",
    "signal",
    "ok",
    "warn",
    "danger",
    "neutral",
    "verdict-verified",
    "verdict-rejected",
    "verdict-uncertain",
    "verdict-review",
]


@pytest.mark.parametrize("token", TEXT_TOKENS)
@pytest.mark.parametrize("background", sorted(BACKGROUNDS))
def test_text_colours_meet_aa(token: str, background: str) -> None:
    assert contrast(_solid(token), BACKGROUNDS[background]) >= 4.5


@pytest.mark.parametrize("token", ["text", "accent"])
def test_text_on_accent_tint_meets_aa(token: str) -> None:
    assert contrast(_solid(token), ACCENT_SOFT) >= 4.5


@pytest.mark.parametrize("fill", ["accent-fill", "accent-fill-hover"])
def test_primary_button_text_meets_aa(fill: str) -> None:
    assert contrast(_solid("on-accent"), _solid(fill)) >= 4.5


def test_glow_matches_the_stylesheet() -> None:
    """PAGE_LIGHTEST above is only meaningful while it mirrors the real gradient."""
    assert "rgba(132, 87, 240, 0.20), transparent 70%" in CSS


def test_stylesheet_survives_the_html_sanitiser() -> None:
    # DOMPurify removes a whole <style> element whose text contains something tag-like.
    assert not re.search(r"<[/\w!]", CSS)


def test_stylesheet_makes_no_external_request() -> None:
    assert "@import" not in CSS
    assert all(url.startswith("data:") for url in re.findall(r'url\("([^"]+)"\)', CSS))


SEGMENT_RULES = dict(
    re.findall(
        r"\.prism-coverage-seg\.prism-tone-([a-z]+)\s*\{\s*background:\s*var\(--prism-([a-z0-9-]+)\);",
        CSS,
    )
)


def test_every_tone_has_a_coverage_segment_rule() -> None:
    assert set(SEGMENT_RULES) == {"ok", "info", "warn", "danger", "neutral"}


@pytest.mark.parametrize("tone", ["ok", "info", "warn", "danger", "neutral"])
def test_coverage_segments_stand_out_from_the_empty_track(tone: str) -> None:
    # WCAG 1.4.11 non-text contrast: a covered segment must not look like the "Not covered" gap.
    assert contrast(_solid(SEGMENT_RULES[tone]), ELEVATED) >= 3.0


def test_verdict_colours_are_distinct() -> None:
    verdicts = [_solid(f"verdict-{v}") for v in ("verified", "rejected", "uncertain", "review")]
    assert len(set(verdicts)) == 4


def test_streamlit_theme_matches_tokens() -> None:
    expected = {
        "primaryColor": TOKENS["accent"],
        "backgroundColor": TOKENS["bg"],
        "secondaryBackgroundColor": TOKENS["bg-elevated"],
        "textColor": TOKENS["text"],
    }
    for key, value in expected.items():
        assert re.search(rf'^{key}\s*=\s*"{re.escape(value.strip())}"', CONFIG, re.MULTILINE), key


def test_entrance_animation_never_hides_text() -> None:
    rise = re.search(r"@keyframes prism-rise \{(.+?)\}\s*\}", CSS)
    assert rise is not None and "opacity" not in rise.group(1)


def test_reduced_motion_is_respected() -> None:
    assert "@media (prefers-reduced-motion: reduce)" in CSS


def test_keyboard_focus_is_visible() -> None:
    assert ":focus-visible" in CSS


def test_contrast_helper_matches_known_values() -> None:
    assert contrast((0, 0, 0), (255, 255, 255)) == pytest.approx(21.0)
    assert contrast((118, 118, 118), (255, 255, 255)) == pytest.approx(4.54, abs=0.01)


def test_scroll_motion_is_optional_and_cannot_hide_folded_or_focused_content() -> None:
    start = CSS.index("@media (prefers-reduced-motion: no-preference)")
    assert "animation-timeline" not in CSS[:start]
    block = CSS[start : CSS.index("@media (prefers-reduced-motion: reduce)", start)]
    assert "@supports (animation-timeline: view())" in block
    assert '[data-testid="stExpander"] [class*="prism-"] { animation: none; }' in block
    assert ":focus-within { opacity: 1 !important;" in block
    assert "scroll-snap" not in CSS


def test_waiting_drawings_are_released_when_the_page_stops_scrolling() -> None:
    """A drawing that waits to be seen would stay empty (a counter would even show 0) in a
    window that fits the whole page. A second animation name, identical in effect, releases it."""
    start = CSS.index("@container style(--prism-fits: 1)")
    block = CSS[start : CSS.index("@media print", start)]
    assert "animation-trigger: none" in block
    for name in ("grow-x", "grow-y", "ray", "needle", "illuminate", "count", "count-hide"):
        assert f"prism-{name}-fit" in block, name
    for twin, body in re.findall(r"^@keyframes (prism-[a-z-]+)-fit (\{.+)$", CSS, re.MULTILINE):
        assert f"@keyframes {twin} {body}" in CSS, twin
    assert "@media print {\n  *, *::before, *::after { animation: none !important; }" in CSS
