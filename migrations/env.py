"""Alembic migration environment for PRISM.

The database URL comes from PRISM settings (``PRISM_DATABASE_URL``), never from alembic.ini.
Logging goes through PRISM's scrubbing formatter so a connection string can't leak a password.

Tests pass an open connection in ``config.attributes["connection"]`` instead, so they can
migrate a separate test database without touching settings.
"""

from alembic import context
from sqlalchemy import pool

import prism.db.models  # noqa: F401  (registers the tables on Base.metadata)
from prism.core.config import get_settings
from prism.core.logging import configure_logging
from prism.db.base import Base
from prism.db.engine import make_engine

target_metadata = Base.metadata


def run_migrations_offline() -> None:
    """Emit SQL to stdout without connecting (``alembic upgrade head --sql``)."""
    settings = get_settings()
    configure_logging(settings.log_level, settings.log_format)
    context.configure(
        url=settings.database_url.get_secret_value(),
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    """Apply migrations over a given connection, or connect using settings."""
    given = context.config.attributes.get("connection")
    if given is not None:
        context.configure(connection=given, target_metadata=target_metadata)
        with context.begin_transaction():
            context.run_migrations()
        return

    settings = get_settings()
    configure_logging(settings.log_level, settings.log_format)
    engine = make_engine(settings.database_url.get_secret_value(), poolclass=pool.NullPool)
    with engine.connect() as connection:
        context.configure(connection=connection, target_metadata=target_metadata)
        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
