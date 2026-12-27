from collections.abc import Iterator
from pathlib import Path

import httpx
import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from github_fake import CLIENT_ID, UI, FakeGitHub
from pydantic import SecretStr, ValidationError
from sqlalchemy import Connection, Engine, create_engine, event, make_url, pool, text
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session, SessionTransaction

from prism.api.deps import get_db, get_github_http
from prism.api.main import create_app
from prism.core.config import Settings
from prism.core.crypto import generate_key

REPO_ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(autouse=True)
def no_waiting_for_github(monkeypatch: pytest.MonkeyPatch) -> None:
    """The GitHub client tries again after a fault; tests need not wait in between."""
    monkeypatch.setattr("prism.github.rest.RETRY_WAITS", (0.0, 0.0))


@pytest.fixture(autouse=True)
def nothing_hidden(monkeypatch: pytest.MonkeyPatch) -> None:
    """One test's configured secrets must not change what another one prints."""
    monkeypatch.setattr("prism.core.logging._hidden", ())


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


@event.listens_for(Session, "after_begin")
def _keep_role(session: Session, transaction: SessionTransaction, connection: Connection) -> None:
    """A rollback also undoes SET ROLE; take the role again."""
    if "role" in session.info:
        connection.execute(text("SET LOCAL ROLE prism_api"))


@pytest.fixture
def auth_settings(settings: Settings) -> Settings:
    """Settings with sign-in configured (fake App credentials, fresh random keys)."""
    return settings.model_copy(
        update={
            "github_app_client_id": CLIENT_ID,
            "github_app_client_secret": SecretStr("fake-client-secret"),
            "github_app_slug": "prism-test",
            "session_secret": SecretStr(generate_key()),
            "token_encryption_key": SecretStr(generate_key()),
            "session_cookie_secure": False,  # the test client speaks plain http
            "ui_base_url": UI,
        }
    )


@pytest.fixture
def github() -> FakeGitHub:
    return FakeGitHub()


@pytest.fixture
def client(auth_settings: Settings, db: Session, github: FakeGitHub) -> Iterator[TestClient]:
    """The API wired to the test database and the simulated GitHub."""
    app = create_app(auth_settings)

    def as_the_api_role() -> Iterator[Session]:
        """Requests run as ``prism_api``, the limited role production uses, so a missing grant
        or a policy that is too strict or too loose fails here and not at a customer."""
        db.flush()
        db.info["role"] = "prism_api"
        db.execute(text("SET LOCAL ROLE prism_api"))
        try:
            yield db
        finally:
            db.info.clear()
            db.rollback()  # like the real one: work that was not committed is gone
            db.execute(text("RESET ROLE"))

    app.dependency_overrides[get_db] = as_the_api_role
    app.dependency_overrides[get_github_http] = lambda: httpx.Client(
        transport=httpx.MockTransport(github.handler)
    )
    with TestClient(app, follow_redirects=False) as test_client:
        yield test_client
