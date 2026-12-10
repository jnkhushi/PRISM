"""Application settings.

All configuration comes from environment variables prefixed with ``PRISM_`` (or from a local
``.env`` file during development). Secrets use ``SecretStr`` so they never appear in ``repr()``
or in logs by accident.
"""

import tempfile
from decimal import Decimal
from functools import lru_cache
from pathlib import Path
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
    # Separate database for tests that need Postgres. Its name must end in "_test": the test
    # fixtures drop and recreate every table in it. Unset = those tests are skipped.
    test_database_url: SecretStr | None = None

    # Origins allowed to call the API from browser JavaScript. Empty: the Streamlit UI calls the
    # API from its server, and browsers only reach the API by top-level navigation (sign-in).
    cors_origins: list[str] = Field(default_factory=list)

    # Budget caps (DEVELOPMENT_ROADMAP open item O1). PROVISIONAL values approved for development
    # only, not final. Do not raise them without the project owner's explicit approval.
    # They are hard limits, enforced by prism.core.budget.BudgetGuard before every model call.
    # Decimal, not float, so money adds up exactly.
    audit_budget_usd: Decimal = Field(default=Decimal("0.10"), gt=0)
    user_daily_budget_usd: Decimal = Field(default=Decimal("0.50"), gt=0)

    # GitHub App (TECH_STACK D-04). Not needed to start the API; code that talks to GitHub
    # refuses to run until both are set. The private key is read from a file outside the
    # repository (SECURITY_THREAT_MODEL TH-08), never from an environment variable.
    github_app_client_id: str | None = None
    github_app_private_key_file: Path | None = None
    github_api_url: str = "https://api.github.com"
    # Pinned REST API version, sent as X-GitHub-Api-Version. 2026-03-10 is the newest version
    # listed by GitHub (checked 2026-12-07); 2022-11-28 is supported until 2028-03-10.
    github_api_version: str = "2026-03-10"

    # The App's URL name (github.com/apps/<slug>), used for the "install the App" link.
    github_app_slug: str | None = None

    # Pull requests larger than either limit are refused or audited scanners-only (NFR-PERF-3).
    pr_max_changed_files: int = Field(default=50, gt=0)
    pr_max_changed_lines: int = Field(default=3000, gt=0)

    # GitHub sign-in (OAuth web flow with PKCE, REQUIREMENTS FR-AUTH-1).
    github_app_client_secret: SecretStr | None = None
    github_web_url: str = "https://github.com"
    # Must match a callback URL registered on the GitHub App exactly.
    github_oauth_redirect_url: str = "http://127.0.0.1:8000/api/auth/github/callback"
    # Where the browser goes after sign-in. Fixed here, never taken from the request.
    ui_base_url: str = "http://127.0.0.1:8501"

    # Sessions. Both keys are 32 random bytes, URL-safe base64 (see .env.example).
    # session_secret derives CSRF tokens; token_encryption_key encrypts GitHub user tokens.
    session_secret: SecretStr | None = None
    token_encryption_key: SecretStr | None = None
    # Secure cookies are only sent over HTTPS. Turn off for plain-http local development only.
    session_cookie_secure: bool = True

    # Review worker (Phase 2 slice). "docker" runs the pinned prism-scanners image with the
    # network disabled (TECH_STACK D-07); "recorded" replays the fixture's recorded scanner run
    # (decision D1, for machines without Docker). Workspaces hold a read-only copy of the head
    # tree for one scan and are deleted afterwards.
    scanner_mode: Literal["docker", "recorded"] = "docker"
    scanner_image: str = "prism-scanners:0.1.0"
    scanner_timeout_seconds: int = Field(default=300, gt=0, le=1800)
    workspace_dir: Path = Path(tempfile.gettempdir()) / "prism-workspaces"
    worker_poll_seconds: float = Field(default=2.0, gt=0)
    job_lease_seconds: int = Field(default=600, gt=0)

    # Master switch for calls to the LLM provider (REQUIREMENTS NFR-SEC-8). Off by default.
    # Phase 4's LLM client must refuse to call the API unless this is true.
    llm_enabled: bool = False


@lru_cache
def get_settings() -> Settings:
    """Load settings once per process."""
    return Settings()  # type: ignore[call-arg]  # values come from the environment
