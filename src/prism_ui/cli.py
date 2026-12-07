"""``prism-ui`` command: runs ``streamlit run`` on the PRISM app.

Run it from the repository root so Streamlit picks up ``.streamlit/config.toml``.
"""

import sys
from pathlib import Path

from streamlit.web import cli as streamlit_cli


def main() -> None:
    app = Path(__file__).with_name("app.py")
    # Local runs listen on loopback only; extra arguments can override these.
    local = ["--server.address", "127.0.0.1", "--server.port", "8501"]
    sys.argv = ["streamlit", "run", str(app), *local, *sys.argv[1:]]
    sys.exit(streamlit_cli.main())
