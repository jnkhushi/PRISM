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
VISIT = "prism_visit"
PLACE = "prism_place"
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


def visit(page: str, slot: str = VISIT) -> int:
    """Counts how often what is shown in ``slot`` changed (by default: the page).

    Reruns that show the same thing keep the number, so an entrance animation (which side of
    ``a``/``b`` a container is on) plays once per change."""
    last, count = st.session_state.get(slot, ("", 0))
    if last != page:
        count += 1
        st.session_state[slot] = (page, count)
    return int(count)


def open_page(params: dict[str, str]) -> None:
    """Go to another page of the app.

    The whole address changes at once. Every separate change is a step in the browser's history,
    so clearing it first would make Back stop at an empty address that shows a different page."""
    if st.query_params.to_dict() != params:
        st.query_params.from_dict(params)
    st.rerun()


def entrance(page: str, place: float) -> str:
    """How the current page came in: a side that alternates per visit, and a direction.

    ``place`` is where the page stands in the navigation. Going to a later page moves one way,
    going back the other. Reruns of the same page keep both, so nothing moves again."""
    previous, way = st.session_state.get(PLACE, (place, "next"))
    before = visits()
    count = visit(page)
    if count != before:
        way = "back" if place < previous else "next"
        st.session_state[PLACE] = (place, way)
    return f"{'a' if count % 2 else 'b'}-{way}"


def visits() -> int:
    """The current visit's number."""
    return int(st.session_state.get(VISIT, ("", 0))[1])


def enter_demo() -> None:
    st.session_state[DEMO_ENTERED] = True


def leave_demo() -> None:
    st.session_state.pop(DEMO_ENTERED, None)
    st.session_state.pop(DEMO_REVIEWS, None)
