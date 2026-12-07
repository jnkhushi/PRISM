"""Streamlit entry point. Start with ``uv run prism-ui`` from the repository root."""

import streamlit as st

from prism_ui import views

st.set_page_config(
    page_title="PRISM",
    page_icon="◆",
    layout="wide",
    initial_sidebar_state="collapsed",
)
views.run()
