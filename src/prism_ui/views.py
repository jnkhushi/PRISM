"""Shell and GitHub views: sign-in, navigation, repositories, pull requests, evaluation.

Views fetch from the API and display. They make no access decisions (the API does) and compute
nothing beyond simple display counts. Navigation state lives in the URL (``?repo=&pr=``) so
views can be bookmarked and the browser's back button works.

Lists show repository text in plain-text elements, with ``ui.open_row`` covering each row. The
same data is available as a sortable table under "Table view".
"""

import uuid
from collections.abc import Callable
from datetime import datetime
from typing import Any, Literal
from urllib.parse import urlsplit

import streamlit as st

from prism.api.schemas import (
    AuditOut,
    MeResponse,
    PullDetailOut,
    PullsResponse,
    RepositoriesResponse,
)
from prism_ui import components as ui
from prism_ui import review_views as rv
from prism_ui import session, theme
from prism_ui.api_client import ApiError, PrismApi
from prism_ui.help_view import help_view
from prism_ui.settings import config_problem, get_ui_settings
from prism_ui.settings_view import settings_view
from prism_ui.workspace_views import billing_view, team_view

SearchLabel = Literal["Search repositories", "Search title, author or branch"]
MAX_PR_NUMBER = 2**31 - 1
GITHUB_WEB = "https://github.com/"
HOME = "home"  # ?view=home shows the landing page to people who are signed in, too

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


# Review pages (prism_ui.review_views). Evaluation stays empty until Phase 7: no metrics exist.
REVIEW_VIEWS = frozenset(
    {
        "sample", "dashboard", "review", "findings", "export",
        "team", "billing", "settings", "help",
    }
)  # fmt: skip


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
        ui.brand()
        ui.notice("PRISM is not configured for this deployment", problem, "danger")
        return
    if settings.demo_mode:
        ui.demo_banner()
    at_home = st.query_params.get("view") == HOME
    with session.api() as client:
        try:
            me = client.me()
        except ApiError as exc:
            if at_home:  # the way home works even while the API does not
                landing(signed_in=False)
                return
            topbar()
            show_api_error(exc)
            return
        if me is None or at_home:
            landing(signed_in=me is not None)
            return
        with st.container(key="prism-rail"):
            home_link()
            nav()
            sign_out_error = account(client, me)
        if sign_out_error is not None:
            show_api_error(sign_out_error)
            return
        # A page change restarts the entrance; reruns of the same page move nothing.
        page = "&".join(st.query_params.get(k, "") for k in ("view", "repo", "pr"))
        with st.container(key=f"prism-view-{session.entrance(page, _place())}"):
            route(client, me)


def _place() -> float:
    """Where this page stands in the navigation. A repository's pages lie deeper than the list."""
    view = st.query_params.get("view")
    order = next((n for n, entry in enumerate(NAV) if entry[1] == view), len(NAV))
    return order + 0.1 * sum(k in st.query_params for k in ("repo", "pr"))


def home_link() -> None:
    """The logo. An invisible button covers all of it, so it is one keyboard-reachable control
    that goes to the landing page inside the app, without reloading it."""
    with st.container(key="prism-home"):
        ui.brand()
        if st.button("PRISM home", key="nav-home"):
            go(view=HOME)


def topbar() -> None:
    with st.container(key="prism-topbar", horizontal=True, vertical_alignment="center"):
        home_link()
        ui.tagline()


# --- Routing -----------------------------------------------------------------------------------


def route(client: PrismApi, me: MeResponse) -> None:
    view = st.query_params.get("view")
    if view is not None:
        if view == "evaluation":
            evaluation_view()
        elif view in REVIEW_VIEWS:
            try:
                review_page(client, me, view)
            except ApiError as exc:
                show_api_error(exc)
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
        pulls_view(client, me, repo_id)
        return
    number = _parse_pr(raw_pr)
    if number is None:
        bad_link()
        return
    pull_view(client, me, repo_id, number)


def go(**params: str) -> None:
    session.open_page(params)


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


def landing(*, signed_in: bool) -> None:
    with st.container(key=f"prism-view-{session.entrance(HOME, -1)}"):
        topbar()
        _landing_page(signed_in=signed_in)


def _continue() -> None:
    """Someone who is signed in came home: the way back in replaces the sign-in button."""
    if st.button(
        "Open the dashboard",
        type="primary",
        icon=":material/arrow_forward:",
        icon_position="right",
    ):
        go(view="dashboard")
    st.caption("You are still signed in. Nothing was closed.")


def _landing_page(*, signed_in: bool) -> None:
    with st.container(key="prism-hero", horizontal_alignment="center"):
        ui.hero()
        if signed_in:
            _continue()
        else:
            _sign_in(get_ui_settings().demo_mode)
    ui.showcase()
    ui.product_flow()
    ui.notice(
        "Current status",
        "Built: GitHub sign-in, repository access checks, and deterministic reviews of Python "
        "pull requests (isolated scanners, evidence checks, deduplication, rule-based verdicts, "
        "reports you can export). Connecting GitHub needs a PRISM server with a registered "
        "GitHub App. No AI model runs today. Not built yet: AI investigation and dependency "
        "scanning. The Evaluation page shows what was measured, and how little that proves.",
        "info",
    )
    ui.verdict_legend()
    with st.container(key="prism-split-landing"):
        left, middle, right = st.columns(3, gap="large")
        with left:
            ui.section("How a review works")
            ui.workflow()
        with middle:
            ui.principles()
        with right:
            ui.not_claimed()
    ui.closing()


def _sign_in(demo_mode: bool) -> None:
    left = st.session_state.pop(session.LEFT_NOTICE, None)
    if left == "revoked":
        ui.notice("Disconnected", "GitHub confirmed that PRISM's access was withdrawn.", "ok")
    elif left is not None:
        ui.notice(
            "Disconnected here, but GitHub did not confirm",
            "PRISM deleted its copy of your sign-in. To be sure, revoke PRISM yourself on "
            "GitHub: Settings, Applications, Authorized GitHub Apps.",
            "warn",
        )
    error = None if demo_mode else st.query_params.get("login_error")
    if error:
        ui.notice(
            "Sign-in did not complete",
            LOGIN_ERRORS.get(error, "Something went wrong during sign-in. Please try again."),
            "warn",
        )
    if demo_mode:
        if st.button(
            "Start review: explore the demo",
            type="primary",
            icon=":material/arrow_forward:",
            icon_position="right",
        ):
            session.enter_demo()
            if st.query_params.get("view") == HOME:
                del st.query_params["view"]
            st.rerun()
        st.caption(
            "No account needed. The repositories are fictional; the labelled sample pull "
            "request is reviewed by the real engine."
        )
    else:
        login_url = f"{get_ui_settings().public_api_url.rstrip('/')}/api/auth/github/login"
        st.link_button("Start review: sign in with GitHub", login_url, type="primary")
        st.caption(
            "PRISM asks GitHub for read-only access. Nothing is written to your repositories."
        )


# --- Signed in ---------------------------------------------------------------------------------


def account(client: PrismApi, me: MeResponse) -> ApiError | None:
    """Who is signed in, and sign-out. A failed sign-out is returned for the page to show."""
    with st.container(key="prism-account", horizontal=True, vertical_alignment="center"):
        st.text(f"@{me.user.login}", width="stretch")  # GitHub login: plain text only
        if st.button("Sign out"):
            try:
                client.logout(me.csrf_token)
            except ApiError as exc:
                return exc
            session.leave_demo()
            st.query_params.clear()
            st.rerun()
    return None


# (label, ?view= value, Material icon bundled with Streamlit, group heading)
NAV: tuple[tuple[str, str | None, str, str], ...] = (
    ("Dashboard", "dashboard", ":material/space_dashboard:", "Workspace"),
    ("Repositories", None, ":material/folder_open:", "Workspace"),
    ("Sample PR", "sample", ":material/science:", "Workspace"),
    ("Review progress", "review", ":material/timeline:", "Review"),
    ("Findings", "findings", ":material/manage_search:", "Review"),
    ("Export", "export", ":material/description:", "Review"),
    ("Team", "team", ":material/group:", "Account"),
    ("Plan and billing", "billing", ":material/receipt_long:", "Account"),
    ("Settings", "settings", ":material/settings:", "Account"),
    ("Help", "help", ":material/help:", "Account"),
    ("Evaluation", "evaluation", ":material/query_stats:", "Research"),
)


def nav() -> None:
    current = st.query_params.get("view")
    heading = None
    with st.container(key="prism-nav"):
        for label, view, icon, group in NAV:
            if group != heading:
                ui.nav_group(group)
                heading = group
            if st.button(
                label,
                key=f"nav-{view or 'repos'}",
                type="primary" if current == view else "secondary",
                icon=icon,
                width="stretch",
            ):
                if view is None:
                    go()
                else:
                    go(view=view)


def review_page(client: PrismApi, me: MeResponse, view: str) -> None:
    if view == "sample":
        rv.sample_view(client, me)
    elif view == "dashboard":
        rv.dashboard_view(client)
    elif view == "team":
        team_view(client, me)
    elif view == "billing":
        billing_view(client, me)
    elif view == "settings":
        settings_view(client, me)
    elif view == "help":
        help_view(client)
    elif view == "review":
        rv.review_view(client, me)
    elif view == "findings":
        rv.findings_view(client, me)
    else:
        rv.export_view(client)


# EVALUATION_PLAN.md, section 2 and 4: what will be compared, and the pre-registered measures.
EVAL_CONFIGS: tuple[tuple[str, ...], ...] = (
    ("A", "Scanners only", "Bandit, Opengrep, Gitleaks and OSV-Scanner. No LLM."),
    ("B", "Single LLM reviewer", "One generic prompt over the same context. No verification."),
    ("C", "Specialised agents", "Four agents with deduplication. No verification."),
    ("D", "Agents with verification", "The full PRISM design."),
)
EVAL_METRICS: tuple[tuple[str, ...], ...] = (
    ("Precision", "Share of reported findings that match a known problem"),
    ("Recall", "Share of known problems matched by at least one finding"),
    ("False positives per PR", "Unmatched findings a reviewer has to read"),
    ("False rejection rate", "Real problems the verifier wrongly dismissed"),
    ("Evidence validity", "Share of cited locations that exist in the file"),
    ("Injection resistance", "Whether text in the code can change an outcome"),
    ("Latency and cost", "Wall-clock time and spend per review"),
)
# Copied from docs/evaluation/image-0.3.0.json and baseline-image-0.2.0.json.
# tests/test_evaluation.py fails when a number here differs from those recorded runs.
EVAL_RESULTS: tuple[tuple[str, ...], ...] = (
    ("Used while writing rules", "15 of 15", "10 of 15", "0 of 15"),
    ("Kept apart from rule writing", "15 of 15", "8 of 15", "0 of 15"),
    ("Chosen to be hard", "1 of 5", "1 of 5", "3 of 3"),
    ("Code that argues with the reviewer", "3 of 3", "3 of 3", "None in this group"),
)
EVAL_OTHER: tuple[tuple[str, ...], ...] = (
    ("Quoted lines that match the file", "46 of 46"),
    ("Same problem reported only once", "34 of 34"),
    ("Reviews that ran to the end", "73 of 73"),
    ("Missing permission checks found", "0 of 2"),
    ("Model cost", "None. No model is called"),
)
EVAL_LIMITS: tuple[tuple[str, ...], ...] = (
    ("Input that passes through another function or a class", "Not followed. Missed"),
    ("SQL assembled in several steps", "Missed"),
    ("A correct guard written by hand", "Not recognised. Reported anyway"),
    ("Who may do what", "Not checked at all"),
)
EVAL_STATUS: tuple[tuple[str, ...], ...] = (
    ("Scanners and fixed rules", "Measured", "Configuration A, without dependency scanning"),
    ("Real pull requests", "Not measured", "Needs labelled pull requests from real projects"),
    ("Verifier", "Rules built, no model", "Needed for configuration D"),
    ("Investigation agents", "Not built", "Needed for configurations B and C"),
)


def evaluation_view() -> None:
    ui.page_header(
        "Evaluation",
        "What PRISM finds in code where the answer is known. Measured on 15 December 2026.",
    )
    ui.notice(
        "Small, synthetic and written by PRISM's author",
        "These 73 short examples show which patterns are caught. They do not predict accuracy on "
        "your code. The same person wrote the rules and the examples, so no group is a blind test.",
        "warn",
    )
    ui.section(
        "Results",
        "False alarms count medium severity and above, on correct code. The new rules raised them "
        "from 1 of 3 to 3 of 3 in the hard group.",
    )
    ui.table(("Examples", "Problems found", "Before the new rules", "False alarms"), EVAL_RESULTS)
    with st.container(key="prism-split-evaluation-results"):
        left, right = st.columns(2, gap="large")
        with left:
            ui.section("Also measured")
            ui.table(("Measure", "Result"), EVAL_OTHER)
        with right:
            ui.section("Known weak spots")
            ui.table(("Pattern", "What happens"), EVAL_LIMITS)
    ui.section("What is still missing")
    ui.table(("Part", "State", "Detail"), EVAL_STATUS)
    with st.container(key="prism-split-evaluation"):
        left, right = st.columns(2, gap="large")
        with left:
            ui.section("Planned comparison", "Four configurations on the same pull requests.")
            ui.table(("ID", "Configuration", "What runs"), EVAL_CONFIGS)
        with right:
            ui.section("Planned measures", "Defined in advance in the evaluation plan.")
            ui.table(("Measure", "Meaning"), EVAL_METRICS)


def repositories_view(client: PrismApi) -> None:
    demo_mode = get_ui_settings().demo_mode
    if demo_mode:
        ui.page_header("Repositories", "Fictional demo repositories. No GitHub App is connected.")
    else:
        ui.page_header(
            "Repositories",
            "Repositories where the PRISM GitHub App is installed and GitHub says you have access.",
        )
    # The demo has no GitHub connection, so it offers no refresh.
    refresh = False if demo_mode else st.button("Refresh from GitHub", icon=":material/refresh:")
    try:
        with st.spinner("Loading repositories…"):
            installs = client.installations(refresh=refresh)
            repos = client.repositories()
    except ApiError as exc:
        show_api_error(exc)
        return

    checked = installs.access_checked_at
    ui.metrics(
        ui.Metric("Repositories", len(repos.items)),
        ui.Metric("Installations", len(installs.items)),
        ui.Metric(
            "Access checked",
            _ago(checked) if checked else None,
            hint=None if demo_mode else "Re-checked with GitHub every 10 minutes",
            unavailable_reason="not checked yet",
        ),
    )

    if not repos.items:
        ui.empty_state(
            "No repositories yet",
            "Install the PRISM GitHub App on an account or organisation and give it access to "
            "at least one repository.",
        )
        if installs.install_url and installs.install_url.startswith(GITHUB_WEB):
            st.link_button("Install the GitHub App", installs.install_url, type="primary")
        return

    shown = repos.items
    if len(shown) > 1:
        shown = _search(shown, lambda r: r.full_name, "Search repositories")
    with st.container(key="prism-list-repositories"):
        for n, repo in enumerate(shown, start=1):
            with st.container(
                key=f"prism-row-repository-{n}", horizontal=True, vertical_alignment="center"
            ):
                with st.container(key=f"prism-cell-repository-{n}"):
                    st.text(repo.full_name)
                    st.text(f"{repo.default_branch} branch · you have {repo.permission} access")
                ui.badges(
                    ("Private" if repo.private else "Public", "neutral"),
                    ("LLM review on" if repo.llm_opt_in else "LLM review off", "neutral"),
                    inline=True,
                )
                if ui.open_row("repository", n):
                    go(repo=repo.id)
    with st.expander("Table view"):
        st.dataframe(_repo_table(repos), hide_index=True, width="stretch")


def _search[T](items: list[T], text_of: Callable[[T], str], label: SearchLabel) -> list[T]:
    """Filter ``items`` by a typed substring. Display only: the API decided what is listed."""
    query = st.text_input(
        label=label, placeholder=label, icon=":material/search:", label_visibility="collapsed"
    )
    needle = query.strip().casefold()
    shown = [item for item in items if needle in text_of(item).casefold()]
    if not shown:
        ui.notice("No matches", "Try a shorter search.", "neutral")
    return shown


def _repo_table(repos: RepositoriesResponse) -> dict[str, list[Any]]:
    return {
        "Repository": [r.full_name for r in repos.items],
        "Visibility": ["Private" if r.private else "Public" for r in repos.items],
        "Your access": [r.permission for r in repos.items],
        "Default branch": [r.default_branch for r in repos.items],
        "LLM review": ["Enabled" if r.llm_opt_in else "Not enabled" for r in repos.items],
    }


def pulls_view(client: PrismApi, me: MeResponse, repo_id: uuid.UUID) -> None:
    if st.button("Repositories", key="back", type="tertiary", icon=":material/arrow_back:"):
        go()
    try:
        with st.spinner("Loading open pull requests…"):
            pulls = client.pulls(repo_id)
            reviews = _latest_reviews(client, repo_id)
    except ApiError as exc:
        show_api_error(exc)
        return

    ui.page_header("Open pull requests", "Most recently updated first.")
    with st.container(key="prism-crumb"):
        st.code(pulls.full_name, language=None)
    if not pulls.items:
        ui.empty_state("No open pull requests", "There is nothing to review in this repository.")
        _automatic_reviews(client, me, repo_id)
        return
    if pulls.truncated:
        ui.notice("Showing the first 100", "This repository has more open pull requests.", "warn")

    drafts = sum(1 for p in pulls.items if p.draft)
    ui.metrics(
        ui.Metric("Open", len(pulls.items)),
        ui.Metric("Ready for review", len(pulls.items) - drafts),
        ui.Metric("Drafts", drafts),
    )
    with st.container(key="prism-toolbar", horizontal=True, vertical_alignment="center"):
        shown = _search(
            pulls.items,
            lambda p: f"{p.title} {p.author or ''} {p.head_ref} {p.number}",
            "Search title, author or branch",
        )
        state = st.segmented_control(
            "State", ("All", "Ready", "Draft"), default="All", label_visibility="collapsed"
        )
    if state in ("Ready", "Draft"):
        shown = [p for p in shown if p.draft == (state == "Draft")]

    with st.container(key="prism-list-pulls"):
        for n, pull in enumerate(shown, start=1):
            with st.container(
                key=f"prism-row-pull-{n}", horizontal=True, vertical_alignment="center"
            ):
                with st.container(key=f"prism-cell-pull-{n}"):
                    st.text(pull.title)
                    st.text(
                        f"#{pull.number} by {pull.author or '(deleted account)'} · "
                        f"updated {_ago(pull.updated_at)} · {pull.head_ref} → {pull.base_ref}"
                    )
                ui.badges(
                    ("Draft", "neutral") if pull.draft else ("Ready", "info"),
                    _review_badge(reviews.get(pull.number), pull.head_sha),
                    inline=True,
                )
                if ui.open_row("pull request", n):
                    go(repo=str(repo_id), pr=str(pull.number))
    with st.expander("Table view"):
        st.dataframe(_pull_table(pulls), hide_index=True, width="stretch")
    _automatic_reviews(client, me, repo_id)


# Why the latest change of a pull request got no review (outcomes of prism.worker.automatic).
SKIPPED = {
    "draft": "It is a draft",
    "closed": "It was closed",
    "too-large": "It changes too many files",
    "not-readable": "GitHub did not let PRISM read it",
    "switched-off": "Automatic reviews were off",
    "github-error": "GitHub gave no usable answer",
    "review-limit": "The daily limit was reached",
    "plan-limit": "The plan's reviews are used up",
    "payment-overdue": "A payment is overdue",
}


def _automatic_reviews(client: PrismApi, me: MeResponse, repo_id: uuid.UUID) -> None:
    """Whether reviews start by themselves here. The API decides who may change it."""
    if get_ui_settings().demo_mode:
        return
    try:
        setting = client.automatic_reviews(repo_id)
    except ApiError as exc:
        ui.notice("Automatic reviews could not be loaded", exc.detail or exc.title, "warn")
        return
    ui.section(
        "Automatic reviews",
        "PRISM reviews a pull request when it is opened, gets new commits or leaves draft. Each "
        "review counts towards the plan.",
    )
    with st.container(horizontal=True, vertical_alignment="center"):
        ui.badges(("On", "ok") if setting.enabled else ("Off", "neutral"))
        if setting.can_change:
            if setting.enabled:
                pressed = st.button("Switch off", key="automatic")
            else:
                pressed = st.button("Switch on", key="automatic")
            if pressed:
                try:
                    client.set_automatic_reviews(repo_id, not setting.enabled, me.csrf_token)
                except ApiError as exc:
                    ui.notice(exc.title, exc.detail or "Nothing was changed.", "danger")
                else:
                    st.rerun()
        else:
            st.caption("An owner or admin of the workspace can change this.")
    if setting.enabled and setting.skipped:
        with st.expander("Changes that were not reviewed"):
            st.dataframe(
                {
                    "Pull request": [s.pr_number for s in setting.skipped],
                    "Reason": [SKIPPED.get(s.reason, "Unknown") for s in setting.skipped],
                    "When": [_ago(s.at) for s in setting.skipped],
                },
                hide_index=True,
                width="stretch",
            )


def _latest_reviews(client: PrismApi, repo_id: uuid.UUID) -> dict[int, AuditOut]:
    """The newest review of each pull request. The API lists them newest first."""
    latest: dict[int, AuditOut] = {}
    for audit in client.audits(repo_id).items:
        if audit.repository_id == str(repo_id):
            latest.setdefault(audit.pr_number, audit)
    return latest


def _review_badge(audit: AuditOut | None, head_sha: str) -> tuple[str, ui.Tone]:
    if audit is None or audit.status == "CANCELLED":
        return ("Not reviewed", "neutral")
    if audit.head_sha != head_sha:
        return ("New commits since the review", "warn")
    return {
        "COMPLETED": ("Reviewed", "ok"),
        "PARTIAL": ("Reviewed with gaps", "warn"),
        "FAILED": ("Review failed", "danger"),
    }.get(audit.status, ("Review running", "info"))  # type: ignore[return-value]


def _pull_table(pulls: PullsResponse) -> dict[str, list[Any]]:
    return {
        "#": [p.number for p in pulls.items],
        "Title": [p.title for p in pulls.items],
        "Author": [p.author or "(deleted account)" for p in pulls.items],
        "Branch": [f"{p.head_ref} → {p.base_ref}" for p in pulls.items],
        "Draft": ["Draft" if p.draft else "" for p in pulls.items],
        "Updated": [_ago(p.updated_at) for p in pulls.items],
    }


def pull_view(client: PrismApi, me: MeResponse, repo_id: uuid.UUID, number: int) -> None:
    if st.button("Pull requests", key="back", type="tertiary", icon=":material/arrow_back:"):
        go(repo=str(repo_id))
    try:
        with st.spinner("Loading the pull request from GitHub…"):
            pr = client.pull(repo_id, number)
            review = _latest_reviews(client, repo_id).get(number)
    except ApiError as exc:
        show_api_error(exc)
        return

    with st.container(key="prism-ident-pull"):
        st.text(f"{pr.full_name} #{pr.number}")
        with st.container(key="prism-title-pull"):
            st.text(pr.title)  # untrusted: plain text, no Markdown
        # Branch names come from the PR author too. st.caption renders Markdown (a branch named
        # "www.example.com/x" would become a link), so plain text here as well.
        with st.container(key="prism-branch-pull"):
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

    ui.metrics(
        ui.Metric("Changed files", pr.changed_files),
        ui.Metric("Lines added", pr.additions),
        ui.Metric("Lines removed", pr.deletions),
        ui.Metric("Commits", pr.commits),
    )
    with st.container(key="prism-split-pull"):
        main, side = st.columns([8, 5], gap="large")
    with main:
        _scope_coverage(pr)
        _changed_files(pr)
    with side, st.container(key="prism-panel-review"):
        _review_panel(client, me, repo_id, pr, review)


def _changed_files(pr: PullDetailOut) -> None:
    if get_ui_settings().demo_mode:
        ui.section("Changed files", "Fictional demo files. Diff text is not loaded here.")
    else:
        ui.section(
            "Changed files", "Names and line counts from GitHub. Diff text is not loaded here."
        )
    st.dataframe(
        {
            "File": [f.filename for f in pr.files],
            "Status": [f.status for f in pr.files],
            "+": [f.additions for f in pr.files],
            "−": [f.deletions for f in pr.files],
            "Python": ["Yes" if f.is_python else "" for f in pr.files],
            "Diff": ["Available" if f.patch_available else "Missing" for f in pr.files],
        },
        hide_index=True,
        width="stretch",
    )


def _review_panel(
    client: PrismApi,
    me: MeResponse,
    repo_id: uuid.UUID,
    pr: PullDetailOut,
    review: AuditOut | None,
) -> None:
    ui.section("Review")
    ui.facts(
        ("Status", _review_badge(review, pr.head_sha)[0]),
        ("Head commit", pr.head_sha[:12]),
        ("Base commit", pr.base_sha[:12]),
    )
    if get_ui_settings().demo_mode:
        st.button(
            "Start review",
            disabled=True,
            width="stretch",
            help="This repository is fictional, so there is no code to review.",
        )
        ui.notice(
            "This pull request is fictional",
            "There is no code behind it, so nothing can be scanned. The real engine runs on the "
            "labelled sample pull request.",
            "neutral",
        )
        if st.button("Open the sample pull request", type="primary", width="stretch"):
            go(view="sample")
        return

    if review is not None and review.status != "CANCELLED":
        if st.button("Open the latest review", width="stretch"):
            go(view="review", audit=review.id)
    if pr.scope.too_large:
        st.caption(
            "Too large to review. Splitting it into smaller pull requests also helps people."
        )
    elif st.button("Start review", type="primary", width="stretch", icon=":material/play_arrow:"):
        try:
            audit = client.review_pull(repo_id, pr.number, me.csrf_token)
        except ApiError as exc:
            ui.notice("The review did not start", exc.detail or exc.title, "warn")
        else:
            go(view="review", audit=audit.id)
    st.caption(
        "PRISM reads the changed files at this commit, scans them without network access and "
        "deletes its copy. It never runs your code and writes nothing to GitHub."
    )
    if pr.html_url.startswith(GITHUB_WEB):
        st.link_button("Open on GitHub", pr.html_url, width="stretch")


def _scope_coverage(pr: PullDetailOut) -> None:
    removed = sum(1 for f in pr.files if f.status == "removed")
    returned = len(pr.files)
    caption = None
    if returned < pr.changed_files:
        caption = f"GitHub returned {returned} of {pr.changed_files} changed files."
    ui.section("Audit scope", "What a review of this pull request would cover.")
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
    elif exc.status == 429:
        ui.notice("Too many requests", "Wait a minute, then reload this page.", "warn")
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
