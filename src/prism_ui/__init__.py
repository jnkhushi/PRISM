"""PRISM's Streamlit UI: a thin client of the PRISM API (TECH_STACK D-14).

Rules for this package:
- Talk to the engine only through the HTTP API (``api_client``), using ``prism.api.schemas``.
  Never import ``prism.db``, ``prism.github``, ``prism.core``, scanners, agents or the LLM code.
  ``tests/test_ui_boundary.py`` enforces this.
- Business logic stays in the API. Pages only fetch and display.
- HTML (``st.html``) is built only in ``components`` and ``theme`` from PRISM's own values.
  Text that came from GitHub or a model is shown with escaping elements (``st.text``,
  ``st.dataframe``, ``st.code``), never as Markdown or HTML (NFR-SEC-9).
"""
