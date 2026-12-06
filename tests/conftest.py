import pytest

from prism.core.config import Settings


@pytest.fixture
def settings() -> Settings:
    """Settings for tests. No real database is needed for anything in Phase 0."""
    return Settings(
        environment="test",
        database_url="postgresql+psycopg://prism:test-password@localhost:5432/prism_test",  # type: ignore[arg-type]
        _env_file=None,  # type: ignore[call-arg]  # ignore a developer's local .env
    )
