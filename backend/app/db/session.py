from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager

from fastapi import HTTPException, Request, status
from sqlalchemy.orm import Session

from app.core.database import DatabaseManager, DatabaseNotConfiguredError


@contextmanager
def session_scope(db_manager: DatabaseManager) -> Iterator[Session]:
    """Yield a managed SQLAlchemy Session with clean rollback on error and guaranteed close."""
    session = db_manager.create_session()
    try:
        yield session
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def get_db_session(request: Request) -> Iterator[Session]:
    """FastAPI dependency providing a request-scoped SQLAlchemy Session."""
    db_manager: DatabaseManager | None = getattr(request.app.state, "db_manager", None)
    if db_manager is None or not db_manager.is_configured:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database is not configured.",
        )

    try:
        with session_scope(db_manager) as session:
            yield session
    except DatabaseNotConfiguredError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database is not configured.",
        ) from exc
