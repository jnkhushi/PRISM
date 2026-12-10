"""Static rules for the Streamlit thin client (D-14, NFR-SEC-9), checked on the source code.

- prism_ui talks to PRISM only over HTTP. From the ``prism`` package it may import only the API
  response schemas, never the database, GitHub, crypto or config modules (which hold secrets).
  One narrow exception: ``demo.py`` (the public demo's in-process API) may import
  ``prism.review.demo_backend``, and the whole ``prism.review`` engine must itself import
  nothing outside ``prism.review`` (decision D1).
- Raw HTML goes out only through ``components.py`` and ``theme.py``, which build it from
  PRISM-owned values. No ``unsafe_allow_html``, no ``st.markdown``/``st.write`` (they render
  Markdown, so GitHub text could become links or images), no custom JS components.
"""

import ast
from pathlib import Path

import pytest

UI_ROOT = Path(__file__).resolve().parents[1] / "src" / "prism_ui"
UI_FILES = sorted(UI_ROOT.rglob("*.py"))
ALLOWED_PRISM_IMPORTS = {"prism.api.schemas"}
PER_FILE_EXCEPTIONS = {"demo.py": {"prism.review.demo_backend"}}
ENGINE_ROOT = UI_ROOT.parent / "prism" / "review"
HTML_FILES = {"components.py", "theme.py"}
BANNED_ST_CALLS = {"markdown", "write", "write_stream", "latex", "help", "experimental_html"}


def _ids(path: Path) -> str:
    return path.relative_to(UI_ROOT).as_posix()


def _imports(tree: ast.AST) -> set[str]:
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            found.add(node.module)
    return found


def _st_calls(tree: ast.AST) -> set[str]:
    """Names called as ``st.<name>(...)`` or ``<anything>.<name>(...)`` on columns etc."""
    calls: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            calls.add(node.func.attr)
    return calls


def test_ui_package_has_source_files() -> None:
    assert {p.name for p in UI_FILES} >= {"views.py", "components.py", "api_client.py"}


@pytest.mark.parametrize("path", UI_FILES, ids=_ids)
def test_only_api_schemas_are_imported_from_prism(path: Path) -> None:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    prism_imports = {m for m in _imports(tree) if m == "prism" or m.startswith("prism.")}
    assert prism_imports <= ALLOWED_PRISM_IMPORTS | PER_FILE_EXCEPTIONS.get(path.name, set())


@pytest.mark.parametrize("path", sorted(ENGINE_ROOT.glob("*.py")), ids=lambda p: p.name)
def test_review_engine_imports_nothing_outside_itself(path: Path) -> None:
    """The demo exception is safe only because the engine never reaches config, DB or GitHub."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    prism_imports = {m for m in _imports(tree) if m == "prism" or m.startswith("prism.")}
    outside = {
        m for m in prism_imports if m != "prism.review" and not m.startswith("prism.review.")
    }
    if path.name == "cli.py":  # the CLI is never imported by the UI
        outside = set()
    assert outside == set()


@pytest.mark.parametrize("path", UI_FILES, ids=_ids)
def test_no_database_or_custom_component_imports(path: Path) -> None:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    banned = ("sqlalchemy", "psycopg", "alembic", "jwt", "cryptography", "streamlit.components")
    hits = {m for m in _imports(tree) for b in banned if m == b or m.startswith(b + ".")}
    assert hits == set()


@pytest.mark.parametrize("path", UI_FILES, ids=_ids)
def test_raw_html_only_in_components_and_theme(path: Path) -> None:
    source = path.read_text(encoding="utf-8")
    calls = _st_calls(ast.parse(source))
    assert "unsafe_allow_html" not in source
    assert calls & BANNED_ST_CALLS == set()
    if path.name not in HTML_FILES:
        assert "html" not in calls, "use components.py for HTML"


def test_components_escape_every_interpolated_value() -> None:
    """Every f-string value in components.py goes through _e() or is a fixed/numeric value."""
    tree = ast.parse((UI_ROOT / "components.py").read_text(encoding="utf-8"))
    allowed_raw = {
        "TONE_ICONS",  # fixed icon table
        "NOT_COVERED_ICON",
        "tone",  # Literal Tone
        "width",  # float, formatted
        "shown",  # built from _e() above
        "hint_html",
        "sub",
        "cap",
        "gap",  # int
        "n",  # int step number
        "state",  # StageState Literal
        "title",  # built with _e() above
        "steps",  # fragments built in this module
        "items",
        "rows",
    }
    constant_tables = {"TONE_ICONS", "STAGE_ICONS", "STAGE_LABELS"}
    unsafe: list[str] = []
    for fstring in ast.walk(tree):
        if not isinstance(fstring, ast.JoinedStr):
            continue
        literal = "".join(
            part.value
            for part in fstring.values
            if isinstance(part, ast.Constant) and isinstance(part.value, str)
        )
        if "<" not in literal:
            continue  # plain text (e.g. aria labels), escaped where it is used
        for node in fstring.values:
            if not isinstance(node, ast.FormattedValue):
                continue
            value = node.value
            if isinstance(value, ast.Call) and getattr(value.func, "id", None) == "_e":
                continue
            if isinstance(value, ast.Call) and isinstance(value.func, ast.Attribute):
                if value.func.attr == "join":
                    continue  # joins of fragments built by this module
            if (
                isinstance(value, ast.Subscript)
                and getattr(value.value, "id", None) in constant_tables
            ):
                continue
            if isinstance(value, ast.Attribute) and value.attr in {"tone", "count", "css"}:
                continue  # Literal tone, int count, VerdictStyle.css from the fixed table
            if (
                isinstance(value, ast.Call)
                and getattr(value.func, "id", None) == "verdict_badge_html"
            ):
                continue  # escapes its own output
            if isinstance(value, ast.Name) and value.id in allowed_raw:
                continue
            unsafe.append(ast.unparse(value))
    assert unsafe == []


# Streamlit calls whose text argument is rendered as Markdown (links, images, emphasis).
MARKDOWN_LABEL_CALLS = {
    "caption",
    "button",
    "link_button",
    "title",
    "header",
    "subheader",
    "info",
    "warning",
    "error",
    "success",
    "toast",
    "metric",
    "expander",
    "spinner",
    "checkbox",
    "toggle",
    "radio",
    "selectbox",
    "text_input",
    "download_button",
    "page_link",
    "tabs",
    "popover",
}


def test_markdown_rendering_calls_in_views_get_constant_text() -> None:
    """GitHub text (titles, branch names, logins) must never reach a Markdown renderer.

    In views.py, every call that renders Markdown gets a string literal; dynamic values are
    shown with st.text, st.code or st.dataframe, which render plain text.
    """
    tree = ast.parse((UI_ROOT / "views.py").read_text(encoding="utf-8"))
    # The one exception: nav() labels its buttons from the constant NAV table.
    allowed = {("nav", "label")}
    dynamic: list[str] = []
    for func in ast.walk(tree):
        if not isinstance(func, ast.FunctionDef):
            continue
        for node in ast.walk(func):
            if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)):
                continue
            if node.func.attr not in MARKDOWN_LABEL_CALLS or not node.args:
                continue
            first = node.args[0]
            if isinstance(first, ast.Constant) and isinstance(first.value, str):
                continue
            if isinstance(first, ast.Name) and (func.name, first.id) in allowed:
                continue
            dynamic.append(f"line {node.lineno}: {ast.unparse(node)}")
    assert dynamic == []


def test_nav_labels_come_from_a_constant_table() -> None:
    tree = ast.parse((UI_ROOT / "views.py").read_text(encoding="utf-8"))
    nav_table = next(
        node.value
        for node in tree.body
        if isinstance(node, ast.AnnAssign) and getattr(node.target, "id", None) == "NAV"
    )
    assert isinstance(nav_table, ast.Tuple)
    for entry in nav_table.elts:
        assert isinstance(entry, ast.Tuple)
        assert all(isinstance(part, ast.Constant) for part in entry.elts)


def test_pull_title_and_branches_use_plain_text() -> None:
    source = (UI_ROOT / "views.py").read_text(encoding="utf-8")
    assert "st.text(pr.title)" in source
    assert 'st.text(f"{pr.head_ref} → {pr.base_ref}")' in source
