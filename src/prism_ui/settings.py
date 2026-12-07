"""UI settings, separate from the API's: the UI never sees database or GitHub secrets.

Values come from ``PRISM_UI_*`` environment variables (or ``.env``). On Streamlit Community
Cloud they can also be set as top-level keys in the app's Secrets (``st.secrets``); an
environment variable wins when both are set.
"""

import os
from functools import lru_cache
from typing import Any, Literal
from urllib.parse import urlsplit

from pydantic_settings import BaseSettings, SettingsConfigDict

LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1", "0.0.0.0"})  # noqa: S104 - a hostname to reject, not a bind


class UISettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="PRISM_UI_", env_file=".env", env_file_encoding="utf-8", extra="ignore"
    )

    # "production" turns on the deployment checks in ``config_problem``.
    environment: Literal["development", "production"] = "development"
    # Labelled demo with built-in fictional data and no API (D-14: the Community Cloud target).
    demo_mode: bool = False
    # Where the Streamlit server reaches the API (server-to-server).
    api_url: str = "http://127.0.0.1:8000"
    # Where the user's browser reaches the API, for the sign-in link. Same in local development;
    # in production both sit behind one origin (D-14, D-18).
    public_api_url: str = "http://127.0.0.1:8000"
    request_timeout_seconds: float = 30.0


def config_problem(settings: UISettings) -> str | None:
    """Why this configuration must not run, or None. Checked before any API call."""
    if settings.environment != "production" or settings.demo_mode:
        return None
    for name in ("api_url", "public_api_url"):
        parts = urlsplit(getattr(settings, name))
        if parts.scheme != "https":
            return f"PRISM_UI_{name.upper()} must use https in production."
        if (parts.hostname or "").lower() in LOCAL_HOSTS:
            return f"PRISM_UI_{name.upper()} points at this machine; set the deployed API's URL."
    return None


def _from_streamlit_secrets() -> dict[str, Any]:
    """Top-level ``PRISM_UI_*`` keys from st.secrets that are not already in the environment."""
    try:
        import streamlit as st

        secrets = dict(st.secrets)
    except Exception:  # no secrets file, or not running under Streamlit
        return {}
    prefix = "PRISM_UI_"
    return {
        key[len(prefix) :].lower(): value
        for key, value in secrets.items()
        if key.startswith(prefix) and key not in os.environ and not isinstance(value, dict)
    }


@lru_cache
def get_ui_settings() -> UISettings:
    return UISettings(**_from_streamlit_secrets())
