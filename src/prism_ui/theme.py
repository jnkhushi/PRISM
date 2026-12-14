"""Obsidian Signal: injects the single stylesheet once per page run."""

from functools import lru_cache
from pathlib import Path

import streamlit as st

STYLES = Path(__file__).with_name("static") / "styles.css"


@lru_cache(maxsize=1)
def _css() -> str:
    return STYLES.read_text(encoding="utf-8")


def inject() -> None:
    # PRISM's own static stylesheet: the only place raw <style> is emitted (NFR-SEC-9).
    st.html(f"<style>{_css()}</style>")
