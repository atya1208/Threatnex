from __future__ import annotations

import logging
import time
from dataclasses import dataclass
from typing import Any, Literal

from sqlalchemy import Engine, create_engine, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import Settings

logger = logging.getLogger("threatnex.database")

DatabaseStatus = Literal["not_configured", "connected", "unavailable"]


class DatabaseNotConfiguredError(RuntimeError):
    """Raised when a database session is requested without DATABASE_URL configured."""


class DatabaseInitializationError(RuntimeError):
    """Raised with credential-safe messaging if SQLAlchemy engine creation fails."""


@dataclass(frozen=True)
class DatabaseHealthResult:
    configured: bool
    status: DatabaseStatus
    detail: str
    latency_ms: float | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "configured": self.configured,
            "status": self.status,
            "latency_ms": self.latency_ms,
            "detail": self.detail,
        }


def build_engine_kwargs(settings: Settings) -> dict[str, Any]:
    """Return explicit SQLAlchemy QueuePool and psycopg 3 engine parameters."""
    return {
        "pool_size": settings.database_pool_size,
        "max_overflow": settings.database_max_overflow,
        "pool_timeout": settings.database_pool_timeout,
        "pool_recycle": settings.database_pool_recycle,
        "pool_pre_ping": True,
        "connect_args": {
            "connect_timeout": settings.database_connect_timeout,
        },
    }


class DatabaseManager:
    """Owns the SQLAlchemy Engine, connection pool, and Session factory lifecycle."""

    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        self._engine: Engine | None = None
        self._session_factory: sessionmaker[Session] | None = None

    @property
    def is_configured(self) -> bool:
        return self._settings.database_configured

    @property
    def engine(self) -> Engine | None:
        return self._engine

    @property
    def session_factory(self) -> sessionmaker[Session] | None:
        return self._session_factory

    def initialize(self) -> None:
        """Initialize SQLAlchemy Engine and Session factory lazily without forcing a connection."""
        if self._engine is not None:
            return

        if not self._settings.database_configured or self._settings.database_url is None:
            logger.info(
                "database_not_configured",
                extra={"event_data": {"configured": False}},
            )
            return

        engine_kwargs = build_engine_kwargs(self._settings)
        try:
            self._engine = create_engine(
                self._settings.database_url.get_secret_value(),
                **engine_kwargs,
            )
        except Exception as exc:
            logger.error(
                "database_engine_init_failed",
                extra={
                    "event_data": {
                        "target": self._settings.masked_database_url,
                        "exception_type": type(exc).__name__,
                    }
                },
            )
            raise DatabaseInitializationError(
                "Failed to initialize the PostgreSQL database engine. "
                "Verify DATABASE_URL format and driver installation."
            ) from None

        self._session_factory = sessionmaker(
            bind=self._engine,
            autoflush=False,
            autocommit=False,
            expire_on_commit=False,
        )

        logger.info(
            "database_engine_initialized",
            extra={
                "event_data": {
                    "configured": True,
                    "target": self._settings.masked_database_url,
                    "pool_size": self._settings.database_pool_size,
                    "max_overflow": self._settings.database_max_overflow,
                    "pool_timeout": self._settings.database_pool_timeout,
                    "pool_recycle": self._settings.database_pool_recycle,
                }
            },
        )

    def create_session(self) -> Session:
        """Create a scoped SQLAlchemy Session bound to the configured connection pool."""
        if self._session_factory is None:
            raise DatabaseNotConfiguredError(
                "Database session requested, but DATABASE_URL is not configured."
            )
        return self._session_factory()

    def check_connection(self) -> DatabaseHealthResult:
        """Execute a real lightweight SELECT 1 probe against PostgreSQL."""
        if not self.is_configured:
            return DatabaseHealthResult(
                configured=False,
                status="not_configured",
                detail="DATABASE_URL is not configured.",
            )

        if self._engine is None:
            try:
                self.initialize()
            except DatabaseInitializationError:
                return DatabaseHealthResult(
                    configured=True,
                    status="unavailable",
                    detail="Database engine failed to initialize.",
                )

        if self._engine is None:
            return DatabaseHealthResult(
                configured=True,
                status="unavailable",
                detail="Database engine failed to initialize.",
            )

        started = time.perf_counter()
        try:
            with self._engine.connect() as connection:
                result = connection.execute(text("SELECT 1")).scalar()
                if result != 1:
                    raise SQLAlchemyError("Unexpected database health probe result.")
            latency_ms = round((time.perf_counter() - started) * 1000, 2)
            return DatabaseHealthResult(
                configured=True,
                status="connected",
                latency_ms=latency_ms,
                detail="PostgreSQL connection verified.",
            )
        except (SQLAlchemyError, OSError) as exc:
            latency_ms = round((time.perf_counter() - started) * 1000, 2)
            logger.error(
                "database_health_check_failed",
                extra={
                    "event_data": {
                        "target": self._settings.masked_database_url,
                        "exception_type": type(exc).__name__,
                        "latency_ms": latency_ms,
                    }
                },
            )
            return DatabaseHealthResult(
                configured=True,
                status="unavailable",
                latency_ms=latency_ms,
                detail="Unable to connect to the configured PostgreSQL database.",
            )

    def dispose(self) -> None:
        """Cleanly close pooled connections during application shutdown."""
        if self._engine is not None:
            self._engine.dispose()
            logger.info("database_engine_disposed")
        self._engine = None
        self._session_factory = None
