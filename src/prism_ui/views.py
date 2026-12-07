"""The Phase 1 views: sign-in, repositories, open pull requests, pull request detail.

Views fetch from the API and display. They make no access decisions (the API does) and compute
nothing beyond simple display counts. Navigation state lives in the URL (``?repo=&pr=``) so
views can be bookmarked and the browser's back button works.
"""

import uuid
from datetime import datetime
from typing import Any
from urllib.parse import urlsplit

import streamlit as st

from prism.api.schemas import MeResponse, PullDetailOut, PullsResponse, RepositoriesResponse
from prism_ui import components as ui
from prism_ui import session, theme
from prism_ui.api_client import ApiError, PrismApi
from prism_ui.settings import config_problem, get_ui_settings

MAX_PR_NUMBER = 2**31 - 1
GITHUB_WEB = "https://github.com/"

# Fixed messages for ?login_error= codes set by the API. Unknown codes are never echoed.
LOGIN_ERRORS = {
    "denied": "Sign-in was cancelled on GitHub.",
    "invalid_state": "The sign-in link expired or was already used. Please try again.",
    "invalid_request": "GitHub returned an incomplete sign-in response. Please try again.",
    "github_error": "GitHub could not complete the sign-in. Please try again.",
    "not_configured": "Sign-in is not configured on this PRISM server.",
}

MODE_BADGES: dict[str, tuple[str, ui.Tone]] = {
    "full": ("In scope: Python changes", "ok"),
    "language_agnostic_only": ("No Python changes: secrets and dependency scans only", "warn"),
    "refused_or_scanners_only": ("Too large: refused or scanners-only", "danger"),
}


# Pages from the product brief whose backend does not exist yet. Each says so plainly.
LATER_VIEWS: dict[str, str] = {
    "dashboard": "Dashboard",
    "review": "Review progress",
    "findings": "Findings",
    "evaluation": "Evaluation",
    "export": "Export",
}


def page_host() -> str | None:
    """The host the browser loaded this page from, or None outside a live session."""
    try:
        url = st.context.url
    except Exception:  # bare script or test runs without a browser session
        return None
    return urlsplit(url).hostname if url else None


def run() -> None:
    theme.inject()
    settings = get_ui_settings()
    problem = config_problem(settings, page_host())
    if problem is not None:
        ui.topbar()
        ui.notice("PRISM is not configured for this deployment", problem, "danger")
        return
    if settings.demo_mode:
        ui.demo_banner()
    with session.api() as client:
        try:
            me = client.me()
        except ApiError as exc:
            ui.topbar()
            show_api_error(exc)
            return
        if me is None:
            landing()
            return
        header(client, me)
        nav()
        route(client)


# --- Routing -----------------------------------------------------------------------------------


def route(client: PrismApi) -> None:
    view = st.query_params.get("view")
    if view is not None:
        if view in LATER_VIEWS:
            later_view(view)
        else:
            bad_link()
        return
    raw_repo = st.query_params.get("repo")
    raw_pr = st.query_params.get("pr")
    if raw_repo is None:
        repositories_view(client)
        return
    repo_id = _parse_uuid(raw_repo)
    if repo_id is None:
        bad_link()
        return
    if raw_pr is None:
        pulls_view(client, repo_id)
        return
    number = _parse_pr(raw_pr)
    if number is None:
        bad_link()
        return
    pull_view(client, repo_id, number)


def go(**params: str) -> None:
    st.query_params.clear()
    for key, value in params.items():
        st.query_params[key] = value
    st.rerun()


def _parse_uuid(value: str) -> uuid.UUID | None:
    try:
        return uuid.UUID(value)
    except ValueError:
        return None


def _parse_pr(value: str) -> int | None:
    return int(value) if value.isdigit() and 0 < int(value) <= MAX_PR_NUMBER else None


def bad_link() -> None:
    ui.notice("This link is not valid", "Go back to your repositories and pick again.", "warn")
    if st.button("Back to repositories"):
        go()


# --- Signed out --------------------------------------------------------------------------------


def landing() -> None:
    ui.topbar()
    ui.hero()
    demo_mode = get_ui_settings().demo_mode
    error = None if demo_mode else st.query_params.get("login_error")
    if error:
        ui.notice(
            "Sign-in did not complete",
            LOGIN_ERRORS.get(error, "Something went wrong during sign-in. Please try again."),
            "warn",
        )
    if demo_mode:
        if st.button("Start review: explore the demo", type="primary"):
            session.enter_demo()
            st.rerun()
        st.caption("Demo mode: fictional data, no GitHub connection, nothing is scanned.")
    else:
        login_url = f"{get_ui_settings().public_api_url.rstrip('/')}/api/auth/github/login"
        st.link_button("Start review: sign in with GitHub", login_url, type="primary")
        st.caption(
            "PRISM asks GitHub for read-only access. Nothing is written to your repositories."
        )
    ui.notice(
        "Current status",
        "Working now: GitHub sign-in, repository access checks and pull request browsing. "
        "Not built yet: scanners, agents, verification, reports and evaluation.",
        "info",
    )
    ui.section("How a review works")
    ui.workflow()
    ui.principles()
    left, right = st.columns(2)
    with left:
        ui.verdict_legend()
    with right:
        ui.not_claimed()


# --- Signed in ---------------------------------------------------------------------------------


def header(client: PrismApi, me: MeResponse) -> None:
    left, right = st.columns([5, 2], vertical_alignment="center")
    with left:
        ui.topbar()
    with right, st.container(key="prism-account"):
        who, out = st.columns([3, 2], vertical_alignment="center")
        who.text(f"@{me.user.login}")  # GitHub login: plain text only
        if out.button("Sign out", width="stretch"):
            try:
                client.logout(me.csrf_token)
            except ApiError as exc:
                show_api_error(exc)
                return
            session.leave_demo()
            st.query_params.clear()
            st.rerun()


NAV: tuple[tuple[str, str | None], ...] = (
    ("Repositories", None),
    ("Dashboard", "dashboard"),
    ("Review progress", "review"),
    ("Findings", "findings"),
    ("Evaluation", "evaluation"),
    ("Export", "export"),
)


def nav() -> None:
    current = st.query_params.get("view")
    # The key gives the block a CSS class so narrow screens get a grid, not six stacked rows.
    with st.container(key="prism-nav"):
        cols = st.columns(len(NAV))
    for col, (label, view) in zip(cols, NAV, strict=True):
        active = current == view
        if col.button(
            label,
            key=f"nav-{view or 'repos'}",
            type="primary" if active else "secondary",
            width="stretch",
        ):
            if view is None:
                go()
            else:
                go(view=view)


def later_view(view: str) -> None:
    title = LATER_VIEWS[view]
    if view == "dashboard":
        ui.section("Dashboard", "Review activity across your repositories.")
        c1, c2, c3 = st.columns(3)
        reason = "no reviews have run; the scanner pipeline is not built yet (Phase 2)"
        with c1:
            ui.stat_card("Reviews", None, unavailable_reason=reason)
        with c2:
            ui.stat_card("Findings", None, unavailable_reason=reason)
        with c3:
            ui.stat_card("Files scanned", None, unavailable_reason=reason)
        ui.section("Scanners", "Planned tools (TECH_STACK D-07). None runs in this version.")
        st.dataframe(
            {
                "Tool": ["Bandit", "Opengrep", "Gitleaks", "OSV-Scanner"],
                "Checks": ["Python security", "Pattern rules", "Secrets", "Dependencies"],
                "Status": ["Not integrated (Phase 2)"] * 4,
            },
            hide_index=True,
            width="stretch",
        )
    elif view == "review":
        ui.section("Review progress", "Each stage reports its real status, errors and timeouts.")
        ui.pipeline_stepper([(stage, "unavailable") for stage in ui.REVIEW_STAGES])
        ui.notice(
            "No reviews can run yet",
            "Starting a review arrives with the scanner pipeline (Phase 2). No stage has run.",
            "neutral",
        )
    elif view == "findings":
        ui.section("Findings", "Filter by severity, verdict and tool; open evidence and history.")
        ui.notice(
            "No findings exist",
            "Findings come from completed reviews (Phases 2–6). This is not a clean result: "
            "nothing has been scanned.",
            "neutral",
        )
        ui.verdict_legend()
    elif view == "evaluation":
        ui.section("Evaluation", "Precision, recall and false-positive rate from real runs only.")
        ui.notice(
            "No evaluation runs",
            "Metrics appear only from real runs with a dataset version and run ID (Phase 7). "
            "No benchmark numbers are shown until then.",
            "neutral",
        )
    else:
        ui.section(title, "JSON and Markdown reports of a completed review.")
        ui.notice(
            "Nothing to export",
            "Reports are generated from completed reviews (Phase 3). No review has run.",
            "neutral",
        )


def repositories_view(client: PrismApi) -> None:
    demo_mode = get_ui_settings().demo_mode
    if demo_mode:
        ui.section("Repositories", "Fictional demo repositories. No GitHub App is connected.")
    else:
        ui.section(
            "Repositories",
            "Repositories where the PRISM GitHub App is installed and GitHub says you have access.",
        )
    # The demo has no GitHub connection, so it offers no refresh.
    refresh = False if demo_mode else st.button("Refresh from GitHub")
    try:
        with st.spinner("Loading repositories…"):
            installs = client.installations(refresh=refresh)
            repos = client.repositories()
    except ApiError as exc:
        show_api_error(exc)
        return

    c1, c2, c3 = st.columns(3)
    with c1:
        ui.stat_card("Installations", len(installs.items))
    with c2:
        ui.stat_card("Repositories", len(repos.items))
    with c3:
        checked = installs.access_checked_at
        ui.stat_card(
            "Access checked",
            _ago(checked) if checked else None,
            hint=None if demo_mode else "Re-checked with GitHub every 10 minutes",
            unavailable_reason="not checked yet",
        )

    if not repos.items:
        ui.notice(
            "No repositories yet",
            "Install the PRISM GitHub App on an account or organisation and give it access to "
            "at least one repository.",
            "neutral",
        )
        if installs.install_url and installs.install_url.startswith(GITHUB_WEB):
            st.link_button("Install the GitHub App", installs.install_url)
        return

    selected = _select_row(_repo_table(repos), key="repos")
    if selected is not None:
        go(repo=repos.items[selected].id)
    st.caption("Select a repository to see its open pull requests.")


def _repo_table(repos: RepositoriesResponse) -> dict[str, list[Any]]:
    return {
        "Repository": [r.full_name for r in repos.items],
        "Visibility": ["Private" if r.private else "Public" for r in repos.items],
        "Your access": [r.permission for r in repos.items],
        "Default branch": [r.default_branch for r in repos.items],
        "LLM review": ["Enabled" if r.llm_opt_in else "Not enabled" for r in repos.items],
    }


def pulls_view(client: PrismApi, repo_id: uuid.UUID) -> None:
    if st.button("← Repositories"):
        go()
    try:
        with st.spinner("Loading open pull requests…"):
            pulls = client.pulls(repo_id)
    except ApiError as exc:
        show_api_error(exc)
        return

    ui.section("Open pull requests", "Most recently updated first.")
    st.code(pulls.full_name, language=None)
    if not pulls.items:
        ui.notice(
            "No open pull requests", "There is nothing to review in this repository.", "neutral"
        )
        return
    if pulls.truncated:
        ui.notice("Showing the first 100", "This repository has more open pull requests.", "warn")

    selected = _select_row(_pull_table(pulls), key="pulls")
    if selected is not None:
        go(repo=str(repo_id), pr=str(pulls.items[selected].number))
    st.caption("Select a pull request to see its changed files and audit scope.")


def _pull_table(pulls: PullsResponse) -> dict[str, list[Any]]:
    return {
        "#": [p.number for p in pulls.items],
        "Title": [p.title for p in pulls.items],
        "Author": [p.author or "(deleted account)" for p in pulls.items],
        "Branch": [f"{p.head_ref} → {p.base_ref}" for p in pulls.items],
        "Draft": ["Draft" if p.draft else "" for p in pulls.items],
        "Updated": [_ago(p.updated_at) for p in pulls.items],
    }


def pull_view(client: PrismApi, repo_id: uuid.UUID, number: int) -> None:
    if st.button("← Pull requests"):
        go(repo=str(repo_id))
    try:
        with st.spinner("Loading the pull request from GitHub…"):
            pr = client.pull(repo_id, number)
    except ApiError as exc:
        show_api_error(exc)
        return

    st.code(f"{pr.full_name} #{pr.number}   {pr.head_sha[:12]}", language=None)
    st.text(pr.title)  # untrusted: plain text, no Markdown
    # Branch names come from the PR author too. st.caption renders Markdown (a branch named
    # "www.example.com/x" would become a link), so plain text here as well.
    st.text(f"{pr.head_ref} → {pr.base_ref}")

    scope = pr.scope
    mode_label, mode_tone = MODE_BADGES[scope.mode_hint]
    flags: list[tuple[str, ui.Tone]] = [(mode_label, mode_tone)]
    if not scope.files_complete:
        flags.append(("Coverage-limited: not every changed file was returned", "warn"))
    if scope.files_without_patch:
        flags.append((f"{scope.files_without_patch} files without a diff from GitHub", "warn"))
    if pr.draft:
        flags.append(("Draft", "neutral"))
    ui.badges(*flags)

    if scope.too_large_reasons:
        ui.notice("Over the size limit", "; ".join(scope.too_large_reasons) + ".", "danger")

    cols = st.columns(4)
    for col, (label, value) in zip(
        cols,
        (
            ("Changed files", pr.changed_files),
            ("Lines added", pr.additions),
            ("Lines removed", pr.deletions),
            ("Commits", pr.commits),
        ),
        strict=True,
    ):
        with col:
            ui.stat_card(label, value)

    _scope_coverage(pr)
    if get_ui_settings().demo_mode:
        ui.section("Changed files", "Fictional demo files. Diff text is not loaded here.")
    else:
        ui.section(
            "Changed files", "Names and line counts from GitHub. Diff text is not loaded here."
        )
    st.dataframe(
        (
            {
                "File": [f.filename for f in pr.files],
                "Status": [f.status for f in pr.files],
                "+": [f.additions for f in pr.files],
                "−": [f.deletions for f in pr.files],
                "Python": ["Yes" if f.is_python else "" for f in pr.files],
                "Diff": ["Available" if f.patch_available else "Missing" for f in pr.files],
            }
        ),
        hide_index=True,
        width="stretch",
    )
    if pr.html_url.startswith(GITHUB_WEB) and not get_ui_settings().demo_mode:
        st.link_button("Open on GitHub", pr.html_url)
    st.button(
        "Start review",
        disabled=True,
        help="Reviews need the scanner pipeline (Phase 2), which is not built yet.",
    )
    ui.notice(
        "Auditing is not available yet",
        "Starting an audit arrives in Phase 2 (scanner pipeline). Nothing has been scanned.",
        "neutral",
    )


def _scope_coverage(pr: PullDetailOut) -> None:
    removed = sum(1 for f in pr.files if f.status == "removed")
    returned = len(pr.files)
    caption = None
    if returned < pr.changed_files:
        caption = f"GitHub returned {returned} of {pr.changed_files} changed files."
    ui.section("Audit scope")
    ui.coverage_bar(
        [
            ui.Segment("Python", pr.scope.python_files_changed, "info"),
            ui.Segment("Other files", pr.scope.non_python_files_changed, "neutral"),
            ui.Segment("Removed", removed, "neutral"),
        ],
        total=pr.changed_files,
        caption=caption,
    )


# --- Shared ------------------------------------------------------------------------------------


def _select_row(frame: dict[str, list[Any]], *, key: str) -> int | None:
    event = st.dataframe(
        frame,
        hide_index=True,
        width="stretch",
        on_select="rerun",
        selection_mode="single-row",
        key=key,
    )
    rows = event.selection.rows if event is not None else []
    return rows[0] if rows else None


def show_api_error(exc: ApiError) -> None:
    login_url = f"{get_ui_settings().public_api_url.rstrip('/')}/api/auth/github/login"
    if exc.slug in ("reauth-required", "not-authenticated"):
        ui.notice("Please sign in again", "Your GitHub sign-in has expired.", "warn")
        st.link_button("Sign in with GitHub", login_url, type="primary")
    elif exc.status == 404:
        ui.notice("Not found", "It does not exist, or you do not have access to it.", "neutral")
        if st.button("Back to repositories"):
            go()
    elif exc.slug == "github-rate-limited":
        ui.notice("GitHub rate limit reached", exc.detail or "Try again later.", "warn")
    elif exc.slug == "api-unreachable":
        ui.notice("PRISM API is not reachable", "Check that the API server is running.", "danger")
    elif exc.slug == "auth-not-configured":
        ui.notice("Sign-in is not configured", "The server has no GitHub App settings yet.", "warn")
    else:
        ui.notice("Something went wrong", exc.title, "danger")


def _ago(moment: datetime) -> str:
    seconds = int((datetime.now(moment.tzinfo) - moment).total_seconds())
    if seconds < 60:
        return "just now"
    for unit, size in (("d", 86400), ("h", 3600), ("min", 60)):
        if seconds >= size:
            return f"{seconds // size} {unit} ago"
    return "just now"
