"""Application settings.

All configuration comes from environment variables prefixed with ``PRISM_`` (or from a local
``.env`` file during development). Secrets use ``SecretStr`` so they never appear in ``repr()``
or in logs by accident.
"""

from decimal import Decimal
from functools import lru_cache
from typing import Literal

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="PRISM_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    environment: Literal["development", "test", "production"] = "development"
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"

    # Example: postgresql+psycopg://prism:<password>@127.0.0.1:5432/prism
    # (use 127.0.0.1 rather than localhost on Windows: see .env.example)
    database_url: SecretStr

    # Origins allowed to call the API directly from a browser. In development the Vite server
    # proxies /api, so the browser normally makes same-origin requests and CORS is not used.
    cors_origins: list[str] = Field(default_factory=lambda: ["http://127.0.0.1:5173"])

    # Budget caps (DEVELOPMENT_ROADMAP open item O1). PROVISIONAL values approved for development
    # only, not final. Do not raise them without the project owner's explicit approval.
    # They are hard limits, enforced by prism.core.budget.BudgetGuard before every model call.
    # Decimal, not float, so money adds up exactly.
    audit_budget_usd: Decimal = Field(default=Decimal("0.10"), gt=0)
    user_daily_budget_usd: Decimal = Field(default=Decimal("0.50"), gt=0)

    # Master switch for calls to the LLM provider (REQUIREMENTS NFR-SEC-8). Off by default.
    # Phase 4's LLM client must refuse to call the API unless this is true.
    llm_enabled: bool = False


@lru_cache
def get_settings() -> Settings:
    """Load settings once per process."""
    return Settings()  # type: ignore[call-arg]  # values come from the environment
