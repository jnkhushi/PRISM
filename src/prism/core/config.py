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
from urllib.parse import unquote, urlsplit

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from prism.billing.plans import PAID_PLANS, read_price
from prism.core.crypto import decode_key, webhook_key


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="PRISM_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        # Otherwise the error about one wrong setting quotes the others, secrets included.
        hide_input_in_errors=True,
    )

    environment: Literal["development", "test", "production"] = "development"
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"
    # "json" writes one JSON object per line, for a log collector.
    log_format: Literal["text", "json"] = "text"

    # Example: postgresql+psycopg://prism:<password>@127.0.0.1:5432/prism
    # (use 127.0.0.1 rather than localhost on Windows: see .env.example)
    database_url: SecretStr
    # Separate database for tests that need Postgres. Its name must end in "_test": the test
    # fixtures drop and recreate every table in it. Unset = those tests are skipped.
    test_database_url: SecretStr | None = None

    # Where the API listens. Containers need 0.0.0.0; only the reverse proxy may reach it there.
    api_host: str = "127.0.0.1"
    api_port: int = Field(default=8000, gt=0, le=65535)
    # Proxies whose X-Forwarded-For header is believed (comma-separated addresses).
    forwarded_allow_ips: str = "127.0.0.1"
    # Requests per minute: per signed-in user, and per address on the sign-in routes.
    rate_limit_user_per_minute: int = Field(default=240, gt=0)
    rate_limit_login_per_minute: int = Field(default=20, gt=0)

    # New customers wait for ``prism-admin activate`` before they can start reviews. Set true
    # only on a development machine.
    workspace_auto_activate: bool = False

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
    # In production only the worker is given the key. This tells the API, which never needs the
    # key itself, that the worker has it and reviews can be accepted.
    github_app_key_on_worker: bool = False
    github_api_url: str = "https://api.github.com"
    # Pinned REST API version, sent as X-GitHub-Api-Version. 2026-03-10 is the newest version
    # listed by GitHub (checked 2026-12-07); 2022-11-28 is supported until 2028-03-10.
    github_api_version: str = "2026-03-10"

    # The App's URL name (github.com/apps/<slug>), used for the "install the App" link.
    github_app_slug: str | None = None

    # Pull requests larger than either limit are refused or audited scanners-only (NFR-PERF-3).
    pr_max_changed_files: int = Field(default=50, gt=0)
    pr_max_changed_lines: int = Field(default=3000, gt=0)

    # Signs GitHub's webhooks. Optional: without it PRISM still learns about uninstalls and
    # suspensions, but from its own hourly check instead of at once.
    github_webhook_secret: SecretStr | None = None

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
    # Key rotation: put the old key in _previous, the new one in token_encryption_key, raise the
    # version, then run ``prism-admin rotate-tokens``. Remove _previous afterwards.
    token_encryption_key_version: int = Field(default=1, ge=1, le=32767)
    token_encryption_key_previous: SecretStr | None = None
    # Secure cookies are only sent over HTTPS. Turn off for plain-http local development only.
    session_cookie_secure: bool = True

    # Review worker (Phase 2 slice). "docker" runs the pinned prism-scanners image with the
    # network disabled (TECH_STACK D-07); "recorded" replays the fixture's recorded scanner run
    # (decision D1, for machines without Docker). Workspaces hold a read-only copy of the head
    # tree for one scan and are deleted afterwards.
    scanner_mode: Literal["docker", "recorded"] = "docker"
    scanner_image: str = "prism-scanners:0.3.0"
    scanner_timeout_seconds: int = Field(default=300, gt=0, le=1800)
    workspace_dir: Path = Path(tempfile.gettempdir()) / "prism-workspaces"
    worker_poll_seconds: float = Field(default=2.0, gt=0)
    job_lease_seconds: int = Field(default=600, gt=0)

    # Billing. "none": plans are agreements the operator records with ``prism-admin set-plan``.
    # "dodo": Dodo Payments hosted checkout. Test keys (dodo_test_...) use its test host and
    # move no money. Live keys are refused until the project owner approves live billing.
    billing_provider: Literal["none", "dodo"] = "none"
    billing_api_key: SecretStr | None = None
    billing_webhook_secret: SecretStr | None = None  # whsec_...
    billing_live_approved: bool = False
    billing_product_solo: str | None = None
    billing_product_team: str | None = None
    billing_product_growth: str | None = None
    # Shown to customers, in this form: "USD 10 per month". Unset: the page says no price is set
    # yet, and the plan cannot be bought. ``prism-billing-check`` compares them with the provider.
    billing_price_solo: str | None = Field(default=None, max_length=60)
    billing_price_team: str | None = Field(default=None, max_length=60)
    billing_price_growth: str | None = Field(default=None, max_length=60)
    # Where customers write for help or to report a security problem. Unset: shown as not set.
    support_email: str | None = Field(default=None, max_length=254)
    # The published legal pages. Real payments are refused while one of them is missing.
    terms_url: str | None = Field(default=None, max_length=300, pattern=r"^https://\S+$")
    privacy_url: str | None = Field(default=None, max_length=300, pattern=r"^https://\S+$")
    refund_url: str | None = Field(default=None, max_length=300, pattern=r"^https://\S+$")

    # Master switch for calls to the LLM provider (REQUIREMENTS NFR-SEC-8). Off by default.
    # Phase 4's LLM client must refuse to call the API unless this is true.
    llm_enabled: bool = False
    # Decision O3: the provider's data terms were reviewed and approved by the project owner.
    # Both switches and the repository's own opt-in are needed before code may leave PRISM.
    llm_data_terms_approved: bool = False

    @model_validator(mode="after")
    def _lease_outlives_a_scan(self) -> Settings:
        # A lease that ends mid-scan would let a second worker start the same review.
        if self.job_lease_seconds < self.scanner_timeout_seconds + 120:
            raise ValueError(
                "PRISM_JOB_LEASE_SECONDS must be at least PRISM_SCANNER_TIMEOUT_SECONDS + 120"
            )
        return self

    @model_validator(mode="after")
    def _billing_is_complete_and_not_live(self) -> Settings:
        if self.billing_provider == "none":
            return self
        if not (self.billing_api_key and self.billing_webhook_secret and self.billing_product_team):
            raise ValueError(
                "billing needs PRISM_BILLING_API_KEY, PRISM_BILLING_WEBHOOK_SECRET and "
                "PRISM_BILLING_PRODUCT_TEAM"
            )
        if not webhook_key(self.billing_webhook_secret):
            # Every message about a payment would be refused, and nobody would notice.
            raise ValueError("PRISM_BILLING_WEBHOOK_SECRET must be the provider's whsec_... value")
        if len(set(self.billing_products.values())) < len(self.billing_products):
            raise ValueError("each plan needs its own product ID")
        for plan, price in self.billing_prices.items():
            if read_price(price) is None:
                raise ValueError(
                    f'PRISM_BILLING_PRICE_{plan.upper()} must look like "USD 10 per month"'
                )
        if self.billing_api_key.get_secret_value().startswith("dodo_test_"):
            return self
        if not self.billing_live_approved:
            raise ValueError(
                "PRISM_BILLING_API_KEY is not a test key, and live billing is not approved"
            )
        # Nobody may be charged without a way to read the terms and to reach someone.
        needed = ("terms_url", "privacy_url", "refund_url", "support_email")
        if missing := [f"PRISM_{name.upper()}" for name in needed if not getattr(self, name)]:
            raise ValueError("live billing also needs " + ", ".join(missing))
        return self

    @property
    def billing_products(self) -> dict[str, str]:
        """Plan -> the provider's product ID, for the plans that have one."""
        return self._by_plan("billing_product_")

    @property
    def billing_prices(self) -> dict[str, str]:
        """Plan -> the price shown to customers, for the plans that have one."""
        return self._by_plan("billing_price_")

    def _by_plan(self, prefix: str) -> dict[str, str]:
        found = {plan.id: getattr(self, prefix + plan.id) for plan in PAID_PLANS}
        return {plan: value for plan, value in found.items() if value}

    @field_validator(
        "token_encryption_key_previous",
        "github_app_private_key_file",  # an empty path would mean the current folder
        "github_app_client_secret",
        "github_webhook_secret",
        "billing_api_key",
        "billing_webhook_secret",
        "billing_product_solo",
        "billing_product_team",
        "billing_product_growth",
        "billing_price_solo",
        "billing_price_team",
        "billing_price_growth",
        "support_email",
        "terms_url",
        "privacy_url",
        "refund_url",
        mode="before",
    )
    @classmethod
    def _blank_means_unset(cls, value: object) -> object:
        return None if isinstance(value, str) and not value.strip() else value

    @model_validator(mode="after")
    def _production_is_safe(self) -> Settings:
        """Refuse to start rather than run in production with a development setting."""
        if self.environment != "production":
            return self
        problems = []
        if not self.session_cookie_secure:
            problems.append("PRISM_SESSION_COOKIE_SECURE must be true")
        if self.workspace_auto_activate:
            problems.append("PRISM_WORKSPACE_AUTO_ACTIVATE must be false")
        if self.scanner_mode != "docker":
            problems.append("PRISM_SCANNER_MODE must be docker")
        for name in ("ui_base_url", "github_oauth_redirect_url", "github_api_url"):
            if not getattr(self, name).startswith("https://"):
                problems.append(f"PRISM_{name.upper()} must use https")
        for name in ("session_secret", "token_encryption_key"):
            value = getattr(self, name)
            # A key that cannot be read would otherwise only show when the first person signs in.
            if value is None or not _is_key(value):
                problems.append(f"PRISM_{name.upper()} must be a generated key")
        previous = self.token_encryption_key_previous
        if previous is not None and not _is_key(previous):
            problems.append("PRISM_TOKEN_ENCRYPTION_KEY_PREVIOUS must be the earlier key")
        if (
            self.session_secret is not None
            and self.token_encryption_key is not None
            and self.session_secret.get_secret_value()
            == self.token_encryption_key.get_secret_value()
        ):
            problems.append("the session and encryption keys must be different")
        # Whoever guesses it can sign webhooks, for example one that says the App was removed.
        webhook = self.github_webhook_secret
        if webhook is not None and len(webhook.get_secret_value()) < 32:
            problems.append("PRISM_GITHUB_WEBHOOK_SECRET must have at least 32 characters")
        if problems:
            raise ValueError("unsafe production settings: " + "; ".join(problems))
        return self

    @property
    def github_app_ready(self) -> bool:
        """Whether this process can act as the GitHub App. Only the worker needs to."""
        return bool(self.github_app_client_id and self.github_app_private_key_file)

    def secret_values(self) -> list[str]:
        """Every configured secret, so that the log can hide them whatever they look like."""
        values = []
        for name in type(self).model_fields:
            value = getattr(self, name)
            if not isinstance(value, SecretStr):
                continue
            text = value.get_secret_value()
            if name.endswith("database_url"):
                # The address itself is useful in a log; only its password is secret.
                password = _url_password(text)
                values += [password, unquote(password)]
            else:
                values.append(text)
        return [v for v in values if v]

    @property
    def github_reviews_possible(self) -> bool:
        """Whether a review can be accepted: the worker will be able to read pull requests."""
        return self.github_app_ready or bool(
            self.github_app_client_id and self.github_app_key_on_worker
        )


def _is_key(value: SecretStr) -> bool:
    try:
        decode_key(value.get_secret_value(), name="key")
    except ValueError:
        return False
    return True


def _url_password(url: str) -> str:
    try:
        return urlsplit(url).password or ""
    except ValueError:
        return ""


@lru_cache
def get_settings() -> Settings:
    """Load settings once per process."""
    return Settings()  # type: ignore[call-arg]  # values come from the environment
