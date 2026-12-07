"""UI settings, separate from the API's: the UI never sees database or GitHub secrets."""

from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class UISettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="PRISM_UI_", env_file=".env", env_file_encoding="utf-8", extra="ignore"
    )

    # Where the Streamlit server reaches the API (server-to-server).
    api_url: str = "http://127.0.0.1:8000"
    # Where the user's browser reaches the API, for the sign-in link. Same in local development;
    # in production both sit behind one origin (D-14, D-18).
    public_api_url: str = "http://127.0.0.1:8000"
    request_timeout_seconds: float = 30.0


@lru_cache
def get_ui_settings() -> UISettings:
    return UISettings()
