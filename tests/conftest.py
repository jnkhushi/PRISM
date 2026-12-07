from collections.abc import Iterator
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from pydantic import ValidationError
from sqlalchemy import Engine, create_engine, make_url, pool
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from prism.core.config import Settings

REPO_ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def settings() -> Settings:
    """Settings for tests that need no real database."""
    return Settings(
        environment="test",
        database_url="postgresql+psycopg://prism:test-password@localhost:5432/prism_test",  # type: ignore[arg-type]
        _env_file=None,  # type: ignore[call-arg]  # ignore a developer's local .env
    )


@pytest.fixture(scope="session")
def db_engine() -> Iterator[Engine]:
    """A migrated, empty Postgres test database (PRISM_TEST_DATABASE_URL).

    Skipped when the variable is not set. Fails loudly if it is set but unusable, so a
    stopped database can't silently turn tests into skips.
    """
    try:
        secret = Settings().test_database_url  # type: ignore[call-arg]
    except ValidationError:
        secret = None
    if secret is None:
        pytest.skip("PRISM_TEST_DATABASE_URL is not set; Postgres tests skipped")
    raw = secret.get_secret_value()
    if not (make_url(raw).database or "").endswith("_test"):
        pytest.fail("Refusing to use a test database whose name does not end in '_test'")

    engine = create_engine(raw, poolclass=pool.NullPool)
    try:
        with engine.connect():
            pass
    except OperationalError:
        pytest.fail("PRISM_TEST_DATABASE_URL is set but Postgres is not reachable")

    # Start from nothing and run the real migrations, which also tests them.
    config = Config(str(REPO_ROOT / "alembic.ini"))
    with engine.begin() as connection:
        config.attributes["connection"] = connection
        command.downgrade(config, "base")
        command.upgrade(config, "head")
    yield engine
    engine.dispose()


@pytest.fixture
def db(db_engine: Engine) -> Iterator[Session]:
    """A session whose changes are rolled back after each test."""
    with db_engine.connect() as connection:
        transaction = connection.begin()
        session = Session(bind=connection, join_transaction_mode="create_savepoint")
        try:
            yield session
        finally:
            session.close()
            transaction.rollback()
