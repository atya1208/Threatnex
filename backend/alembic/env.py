from __future__ import annotations

from logging.config import fileConfig

from sqlalchemy import engine_from_config, pool

from alembic import context
from app.core.config import Settings

# Importing Base from app.db also registers Organization and User on Base.metadata.
from app.db import Base

config = context.config

if config.config_file_name is not None:
    fileConfig(config.config_file_name)

target_metadata = Base.metadata


def get_database_url() -> str:
    """Resolve DATABASE_URL safely from Settings or explicit Alembic override."""
    configured_url = config.get_main_option("sqlalchemy.url", "").strip()
    if configured_url:
        return configured_url

    settings = Settings()
    if settings.database_url is None:
        raise RuntimeError(
            "DATABASE_URL is not configured. Set DATABASE_URL in backend/.env "
            "or your environment before running online Alembic migrations."
        )
    return settings.database_url.get_secret_value()


def run_migrations_offline() -> None:
    """Run migrations in 'offline' mode (SQL script generation without DB socket)."""
    url = config.get_main_option("sqlalchemy.url", "").strip()
    if not url:
        settings = Settings()
        url = (
            settings.database_url.get_secret_value()
            if settings.database_url is not None
            else "postgresql+psycopg://offline_placeholder@localhost:5432/threatnex"
        )

    context.configure(
        url=url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        compare_type=True,
        compare_server_default=True,
    )

    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    """Run migrations in 'online' mode against the configured PostgreSQL database."""
    raw_url = get_database_url()
    # Escape '%' because Alembic ConfigParser treats '%' as interpolation syntax
    config.set_main_option("sqlalchemy.url", raw_url.replace("%", "%%"))

    connectable = engine_from_config(
        config.get_section(config.config_ini_section, {}),
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )

    with connectable.connect() as connection:
        context.configure(
            connection=connection,
            target_metadata=target_metadata,
            compare_type=True,
            compare_server_default=True,
        )

        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
