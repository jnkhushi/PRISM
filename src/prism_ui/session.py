"""Per-run access to the API with the viewer's own session cookie.

In demo mode the client talks to ``prism_ui.demo`` instead of a network API, and the
"session" is only a flag in this browser tab's Streamlit session state.
"""

import httpx
import streamlit as st

from prism_ui import demo
from prism_ui.api_client import SESSION_COOKIE, PrismApi
from prism_ui.settings import get_ui_settings

DEMO_ENTERED = "prism_demo_entered"
DEMO_REVIEWS = "prism_demo_reviews"
LEFT_NOTICE = "prism_left"  # shown once on the landing page after disconnecting

# Tests replace these two hooks; nothing else in the app needs to know about them.
transport_override: httpx.BaseTransport | None = None


def read_session_cookie() -> str | None:
    """The viewer's ``prism_session`` cookie from the request that opened this page."""
    try:
        value = st.context.cookies.get(SESSION_COOKIE)
    except Exception:  # no request context, e.g. a bare script run
        return None
    return value if isinstance(value, str) else None


def api() -> PrismApi:
    settings = get_ui_settings()
    if settings.demo_mode:
        cookie = demo.DEMO_SESSION if st.session_state.get(DEMO_ENTERED) else None
        reviews = st.session_state.setdefault(DEMO_REVIEWS, {})
        return PrismApi(demo.DEMO_API_URL, cookie, transport=demo.transport(reviews))
    return PrismApi(
        settings.api_url,
        read_session_cookie(),
        timeout=settings.request_timeout_seconds,
        transport=transport_override,
    )


def enter_demo() -> None:
    st.session_state[DEMO_ENTERED] = True


def leave_demo() -> None:
    st.session_state.pop(DEMO_ENTERED, None)
    st.session_state.pop(DEMO_REVIEWS, None)
