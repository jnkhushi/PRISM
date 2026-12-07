"""Streamlit entry point. Start with ``uv run prism-ui`` from the repository root."""

import streamlit as st

from prism_ui import views


def main() -> None:
    st.set_page_config(
        page_title="PRISM",
        page_icon="◆",
        layout="wide",
        initial_sidebar_state="collapsed",
    )
    views.run()


if __name__ == "__main__":  # Streamlit runs this file as __main__ on every rerun
    main()
