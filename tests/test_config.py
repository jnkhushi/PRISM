from decimal import Decimal

import pytest
from pydantic import ValidationError

from prism.core.config import Settings


def test_database_url_is_hidden_in_repr(settings: Settings) -> None:
    assert "test-password" not in repr(settings)
    assert "test-password" in settings.database_url.get_secret_value()


def test_database_url_is_required(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("PRISM_DATABASE_URL", raising=False)

    with pytest.raises(ValidationError):
        Settings(_env_file=None)  # type: ignore[call-arg]


def test_settings_read_prefixed_environment_variables(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PRISM_DATABASE_URL", "postgresql+psycopg://u:p@h/db")
    monkeypatch.setenv("PRISM_LOG_LEVEL", "DEBUG")

    s = Settings(_env_file=None)  # type: ignore[call-arg]

    assert s.log_level == "DEBUG"


def test_provisional_budget_defaults_and_llm_off(settings: Settings) -> None:
    # O1: provisional caps. Changing these defaults needs explicit owner approval.
    assert settings.audit_budget_usd == Decimal("0.10")
    assert settings.user_daily_budget_usd == Decimal("0.50")
    # NFR-SEC-8: LLM calls are off unless explicitly enabled.
    assert settings.llm_enabled is False


def test_budget_must_be_positive(settings: Settings) -> None:
    with pytest.raises(ValidationError):
        Settings(
            database_url=settings.database_url,
            audit_budget_usd=Decimal("0"),
            _env_file=None,  # type: ignore[call-arg]
        )


@pytest.mark.parametrize("blank", ["", "   "])
def test_blank_github_settings_are_not_set(monkeypatch: pytest.MonkeyPatch, blank: str) -> None:
    """Copied from the example and never filled in. The API must not promise reviews then."""
    monkeypatch.setenv("PRISM_DATABASE_URL", "postgresql+psycopg://u:p@h/db")
    monkeypatch.setenv("PRISM_GITHUB_APP_CLIENT_ID", "Iv23liTEST")
    for name in ("PRIVATE_KEY_FILE", "CLIENT_SECRET"):
        monkeypatch.setenv(f"PRISM_GITHUB_APP_{name}", blank)
    monkeypatch.setenv("PRISM_GITHUB_WEBHOOK_SECRET", blank)

    s = Settings(_env_file=None)  # type: ignore[call-arg]

    assert (s.github_app_private_key_file, s.github_app_client_secret) == (None, None)
    assert s.github_webhook_secret is None
    assert not s.github_reviews_possible
