"""Settings page: workspace limits, retention, export, deletion and disconnecting GitHub.

The API enforces every rule shown here (who may delete, what is kept). This page only asks,
and it asks twice before anything that cannot be undone.
"""

import streamlit as st

from prism.api.schemas import MeResponse, RepositoryOut, WorkspaceOut
from prism_ui import components as ui
from prism_ui import session
from prism_ui.api_client import ApiError, PrismApi
from prism_ui.settings import get_ui_settings

GITHUB_WEB = "https://github.com/"
WORKSPACE_STATES: dict[str, tuple[str, ui.Tone]] = {
    "ACTIVE": ("Active", "ok"),
    "PENDING": ("Waiting for activation", "warn"),
    "SUSPENDED": ("Suspended", "danger"),
}


def settings_view(client: PrismApi, me: MeResponse) -> None:
    ui.page_header("Settings", "Limits, stored data and the GitHub connection.")
    if get_ui_settings().demo_mode:
        ui.empty_state(
            "Nothing to set in the demo",
            "The demo has no accounts and no GitHub connection. Its reviews live only in this "
            "browser session.",
        )
        return
    _workspaces(client.workspaces().items)
    _stored_data(client, me)
    _connection(client, me)


def _workspaces(items: list[WorkspaceOut]) -> None:
    ui.section("Workspaces", "One for each GitHub account where the PRISM App is installed.")
    if not items:
        ui.empty_state("No workspace yet", "Install the PRISM GitHub App to create one.")
        return
    for n, workspace in enumerate(items, start=1):
        with st.container(key=f"prism-panel-workspace-{n}"):
            st.text(workspace.login)
            ui.badges(WORKSPACE_STATES[workspace.status])
            ui.facts(
                (
                    "Reviews today",
                    f"{workspace.reviews_used_today} of {workspace.daily_review_limit}",
                ),
                ("Reviews kept for", f"{workspace.retention_days} days, then deleted"),
            )
            if workspace.status == "PENDING":
                st.caption(
                    "PRISM switches on new workspaces by hand. You can browse pull requests and "
                    "run the sample review until then."
                )


def _stored_data(client: PrismApi, me: MeResponse) -> None:
    ui.section(
        "Stored reviews",
        "PRISM keeps findings and a few lines of code around each one. It does not keep your "
        "source files after a review.",
    )
    repos = client.repositories().items
    if not repos:
        ui.empty_state("No repositories", "There is nothing stored for you to export.")
        return
    names = {r.full_name: r for r in repos}
    chosen = names[st.selectbox("Repository", list(names))]
    with st.container(horizontal=True):
        if st.button("Prepare export", icon=":material/download:"):
            st.session_state["prism_export"] = (chosen.id, client.export_repository(chosen.id))
    ready = st.session_state.get("prism_export")
    if ready and ready[0] == chosen.id:
        st.download_button(
            "Download all reports (JSON)",
            ready[1],
            file_name=f"prism-export-{chosen.id}.json",
            mime="application/json",
        )
    _delete_reviews(client, me, chosen)


def _delete_reviews(client: PrismApi, me: MeResponse, repo: RepositoryOut) -> None:
    if repo.permission != "admin":
        st.caption("Deleting every review of a repository needs admin access to it on GitHub.")
        return
    sure = st.checkbox("Permanently delete every review of this repository, for everyone")
    if st.button("Delete all reviews", disabled=not sure):
        try:
            deleted = client.delete_repository_reviews(repo.id, me.csrf_token)
        except ApiError as exc:
            ui.notice("Nothing was deleted", exc.detail or exc.title, "danger")
            return
        st.session_state.pop("prism_export", None)
        ui.notice("Deleted", f"{deleted} review(s) were permanently deleted.", "ok")


def _connection(client: PrismApi, me: MeResponse) -> None:
    ui.section("GitHub connection", "What PRISM may read, and how to take it back.")
    install_url = client.installations().install_url
    if install_url and install_url.startswith(GITHUB_WEB):
        st.link_button("Choose repositories on GitHub", install_url)
    st.caption(
        "Uninstalling the App on GitHub stops PRISM from reading the repositories at once. "
        "Disconnecting here removes only your own sign-in."
    )
    sure = st.checkbox("Sign me out everywhere and withdraw my GitHub authorization")
    if st.button("Disconnect GitHub", disabled=not sure):
        _leave(client, me, delete=False)
    gone = st.checkbox("Delete my PRISM account. Reviews of team repositories stay with the team")
    if st.button("Delete my account", disabled=not gone):
        _leave(client, me, delete=True)


def _leave(client: PrismApi, me: MeResponse, *, delete: bool) -> None:
    try:
        if delete:
            revoked = client.delete_account(me.csrf_token)
        else:
            revoked = client.disconnect(me.csrf_token)
    except ApiError as exc:
        ui.notice("That did not work", exc.detail or exc.title, "danger")
        return
    st.session_state[session.LEFT_NOTICE] = "revoked" if revoked else "not-revoked"
    st.query_params.clear()
    st.rerun()
