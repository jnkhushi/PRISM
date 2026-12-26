"""PRISM's look: one stylesheet and two drawings, injected once per page run.

The drawings are SVG files next to the stylesheet. Streamlit's sanitiser removes SVG tags from
HTML, so each file is embedded as a data URI in a CSS variable. Nothing is downloaded.
"""

from functools import lru_cache
from pathlib import Path
from urllib.parse import quote

import streamlit as st

STATIC = Path(__file__).with_name("static")
STYLES = STATIC / "styles.css"
ART = ("mark", "glass")


def art_uri(name: str) -> str:
    svg = " ".join((STATIC / f"{name}.svg").read_text(encoding="utf-8").split())
    return "data:image/svg+xml," + quote(svg, safe=" ='/:;,()@.-")


@lru_cache(maxsize=1)
def _css(changed: int) -> str:
    """``changed`` is the newest file time: an edited design is never served from the cache."""
    art = "".join(f'--prism-art-{name}: url("{art_uri(name)}");' for name in ART)
    return f":root {{{art}}}\n{STYLES.read_text(encoding='utf-8')}"


def inject() -> None:
    changed = max(path.stat().st_mtime_ns for path in STATIC.iterdir())
    # PRISM's own static files: the only place raw <style> is emitted (NFR-SEC-9).
    st.html(f"<style>{_css(changed)}</style>")
