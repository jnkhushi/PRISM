"""Entry point for hosted Streamlit (e.g. Community Cloud): ``streamlit run streamlit_app.py``.

Local development uses ``uv run prism-ui`` instead. If the host did not install this project
as a package, the ``src/`` directory is added to the import path so ``prism_ui`` is found.
"""

import sys
from pathlib import Path

try:
    import prism_ui  # noqa: F401
except ModuleNotFoundError:
    sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))

from prism_ui.app import main  # noqa: E402

main()  # called on every rerun; importing alone would render only once
