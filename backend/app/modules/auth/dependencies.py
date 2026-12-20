from __future__ import annotations

from collections.abc import Generator

from fastapi import Depends, HTTPException, Request
from sqlalchemy.orm import Session

from app.core.database import DatabaseManager, DatabaseNotConfiguredError
from app.db.models import User, UserSession
from app.modules.auth.service import resolve_active_session, verify_session_csrf

SESSION_COOKIE_NAME = "threatnex_session"
CSRF_COOKIE_NAME = "threatnex_csrf"
CSRF_HEADER_NAME = "X-CSRF-Token"


def get_auth_db_session(request: Request) -> Generator[Session, None, None]:
    """Provide a request-scoped DB session or fail cleanly with HTTP 503 when unconfigured."""
    db_manager: DatabaseManager = request.app.state.db_manager
    try:
        session = db_manager.create_session()
    except DatabaseNotConfiguredError:
        raise HTTPException(
            status_code=503,
            detail="PostgreSQL database is not configured for authentication.",
        ) from None
    try:
        yield session
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def get_current_session(
    request: Request,
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> tuple[UserSession, User]:
    """Authenticate request from HttpOnly session cookie (fail-closed HTTP 401)."""
    raw_token = request.cookies.get(SESSION_COOKIE_NAME)
    resolved = resolve_active_session(db, raw_token)
    if resolved is None:
        raise HTTPException(status_code=401, detail="Authentication required.")
    return resolved


def require_csrf(
    request: Request,
    auth: tuple[UserSession, User] = Depends(get_current_session),  # noqa: B008
) -> tuple[UserSession, User]:
    """Enforce session-bound CSRF header verification on state-changing requests."""
    session_record, _user = auth
    provided = request.headers.get(CSRF_HEADER_NAME)
    if not verify_session_csrf(session_record, provided):
        raise HTTPException(status_code=403, detail="Invalid or missing CSRF token.")
    return auth
