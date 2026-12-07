"""``prism-ui`` command: runs ``streamlit run`` on the PRISM app.

Run it from the repository root so Streamlit picks up ``.streamlit/config.toml``.
"""

import sys
from pathlib import Path

from streamlit.web import cli as streamlit_cli


def main() -> None:
    app = Path(__file__).with_name("app.py")
    sys.argv = ["streamlit", "run", str(app), *sys.argv[1:]]
    sys.exit(streamlit_cli.main())
