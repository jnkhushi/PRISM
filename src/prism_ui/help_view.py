"""The first-steps checklist and the help page.

Each step is ticked from what the API reports right now, never from a stored flag, so the list
cannot claim something that is not true.
"""

import streamlit as st

from prism.api.schemas import AuditOut
from prism_ui import components as ui
from prism_ui.api_client import ApiError, PrismApi
from prism_ui.settings import get_ui_settings
from prism_ui.workspace_views import policy_links

GITHUB_WEB = "https://github.com/"

QUESTIONS: tuple[tuple[str, str], ...] = (
    (
        "What does PRISM check?",
        "Changed Python files for a defined set of problems: injection, unsafe file paths, "
        "server-side requests and redirects built from request data, unverified tokens, unsafe "
        "deserialisation and weak crypto. Changed files of any kind for credentials. Each "
        "review lists what it did not check.",
    ),
    (
        "What do the verdicts mean?",
        "Confirmed: fixed rules found enough evidence in the code itself. Rejected: the evidence "
        "speaks against it, and the finding says why. Needs human review: a real signal that "
        "rules cannot settle. Inconclusive: something needed for a decision was missing.",
    ),
    (
        "Does a clean report mean the code is safe?",
        "No. It means these checks found nothing in these changes. Logic errors, missing "
        "permission checks and input that travels through several functions are not covered. "
        "The Evaluation page shows what was measured. Keep reviewing by hand.",
    ),
    (
        "Is my code sent to an AI model?",
        "No. This version makes no model calls. Reviews run with scanners and fixed rules.",
    ),
    (
        "What does PRISM keep?",
        "Findings with a few lines of code around each one, the report and the review's history. "
        "The source files are deleted as soon as the review ends. Credentials in findings are "
        "masked. Admins choose how long reviews are kept.",
    ),
    (
        "Why can I not see a repository?",
        "Both must be true: the PRISM App is installed for it, and GitHub says you can read it. "
        "Use Refresh from GitHub under Repositories after changing either.",
    ),
    (
        "Why is a review partial or failed?",
        "Partial: a scanner stopped or a file could not be read; the report names it. Failed: "
        "no report could be made, and the review page says why. Failed reviews are not counted.",
    ),
    (
        "How do I stop using PRISM?",
        "Cancel the plan, delete the workspace under Settings, then uninstall the App on GitHub. "
        "Uninstalling alone also ends access within the hour, and the data goes after 30 days.",
    ),
)


def get_started(client: PrismApi, audits: list[AuditOut]) -> None:
    """What is left to do before the first real review. Disappears once there is one."""
    if get_ui_settings().demo_mode or any(a.source == "GITHUB" for a in audits):
        return
    installs = client.installations()
    workspaces = client.workspaces().items
    active = any(w.status == "ACTIVE" for w in workspaces)
    ui.section("Get started", "Four steps to the first review of your own pull request.")
    ui.checks(
        ("Signed in with GitHub", "Done", "ok"),
        _step("PRISM App installed on a repository", bool(workspaces)),
        _step("Workspace activated by the PRISM operator", active, waiting=bool(workspaces)),
        _step("First pull request reviewed", False),
    )
    if not workspaces:
        st.caption(
            "Choose only the repositories PRISM should see. It asks for read access to code and "
            "pull requests and cannot change anything. You may need an organisation owner."
        )
        url = installs.install_url
        if url and url.startswith(GITHUB_WEB):
            st.link_button("Install the GitHub App", url, type="primary")
        else:
            st.caption("This server has no GitHub App configured yet.")
    elif not active:
        st.caption("Until then you can browse pull requests.")


def _step(label: str, done: bool, *, waiting: bool = False) -> tuple[str, str, ui.Tone]:
    if done:
        return (label, "Done", "ok")
    return (label, "Waiting", "warn") if waiting else (label, "To do", "neutral")


def help_view(client: PrismApi) -> None:
    ui.page_header("Help", "How PRISM works, its limits, and how to reach someone.")
    ui.section("Common questions")
    for question, answer in QUESTIONS:
        with st.expander(question):
            st.text(answer)
    ui.section("Contact")
    if get_ui_settings().demo_mode:
        st.caption("This is the public demo. Report problems in the project's GitHub repository.")
        return
    try:
        about = client.about()
    except ApiError:
        about = None
    if about is None or about.support_email is None:
        ui.notice(
            "No support address is set",
            "The operator of this server has not published one. Ask whoever gave you the link.",
            "warn",
        )
    else:
        st.text(f"Support and security reports: {about.support_email}")
        st.caption("For a problem with a review, include its ID. Never send code or credentials.")
    if about is not None:
        policy_links(
            ("Terms", about.terms_url),
            ("Privacy policy", about.privacy_url),
            ("Refund policy", about.refund_url),
        )
        st.caption(f"PRISM {about.version}")
