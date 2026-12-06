"""Alembic migration environment for PRISM.

The database URL comes from PRISM settings (``PRISM_DATABASE_URL``), never from alembic.ini.
Logging goes through PRISM's scrubbing formatter so a connection string can't leak a password.
"""

from alembic import context
from sqlalchemy import create_engine, pool

from prism.core.config import get_settings
from prism.core.logging import configure_logging
from prism.db.base import Base

# Import model modules here as they are added (Phase 1+), so autogenerate can see them.
# e.g. import prism.db.models  # noqa: F401

settings = get_settings()
configure_logging(settings.log_level)

target_metadata = Base.metadata


def run_migrations_offline() -> None:
    """Emit SQL to stdout without connecting (``alembic upgrade head --sql``)."""
    context.configure(
        url=settings.database_url.get_secret_value(),
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    """Connect to the database and apply migrations."""
    engine = create_engine(settings.database_url.get_secret_value(), poolclass=pool.NullPool)
    with engine.connect() as connection:
        context.configure(connection=connection, target_metadata=target_metadata)
        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
