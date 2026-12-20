from __future__ import annotations

from fastapi import APIRouter, Depends, Request, Response
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.database import DatabaseManager, DatabaseNotConfiguredError
from app.core.errors import build_error_payload
from app.core.logging import request_id_ctx
from app.db.models import User, UserSession
from app.modules.auth import repository
from app.modules.auth.dependencies import (
    CSRF_COOKIE_NAME,
    SESSION_COOKIE_NAME,
    get_auth_db_session,
    get_current_session,
    require_csrf,
)
from app.modules.auth.schemas import (
    AuthSessionResponse,
    AuthStatusResponse,
    BootstrapRequest,
    LoginRequest,
    PublicUserResponse,
)
from app.modules.auth.service import (
    SESSION_TTL,
    AuthError,
    IssuedSession,
    authenticate_user,
    bootstrap_workspace,
    logout_session,
    resolve_active_session,
)
from app.modules.security.rate_limit import (
    SlidingWindowRateLimiter,
    make_rate_limit_dependency,
)

router = APIRouter(prefix="/auth", tags=["Authentication"])

_login_rate_limiter = SlidingWindowRateLimiter(max_requests=10, window_seconds=60.0)
_bootstrap_rate_limiter = SlidingWindowRateLimiter(max_requests=5, window_seconds=60.0)
_check_login_rate = make_rate_limit_dependency(_login_rate_limiter)
_check_bootstrap_rate = make_rate_limit_dependency(_bootstrap_rate_limiter)


def _to_public_user(user: User) -> PublicUserResponse:
    return PublicUserResponse(
        id=user.id,
        email=user.email,
        display_name=user.display_name,
        role=user.role,
        organization_id=user.organization_id,
        is_active=user.is_active,
        last_login_at=user.last_login_at,
    )


def _request_id(request: Request) -> str:
    state_id = getattr(request.state, "request_id", None)
    if isinstance(state_id, str) and state_id:
        return state_id
    return request_id_ctx.get()


def _error_response(request: Request, err: AuthError) -> JSONResponse:
    rid = _request_id(request)
    return JSONResponse(
        status_code=err.status_code,
        content=build_error_payload(code=err.code, message=err.message, request_id=rid),
        headers={"X-Request-ID": rid},
    )


def _set_auth_cookies(response: Response, issued: IssuedSession, *, secure: bool) -> None:
    max_age = int(SESSION_TTL.total_seconds())
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=issued.raw_session_token,
        httponly=True,
        secure=secure,
        samesite="lax",
        max_age=max_age,
        path="/",
    )
    response.set_cookie(
        key=CSRF_COOKIE_NAME,
        value=issued.raw_csrf_token,
        httponly=False,
        secure=secure,
        samesite="lax",
        max_age=max_age,
        path="/",
    )


def _clear_auth_cookies(response: Response, *, secure: bool) -> None:
    response.delete_cookie(key=SESSION_COOKIE_NAME, path="/", secure=secure, samesite="lax")
    response.delete_cookie(key=CSRF_COOKIE_NAME, path="/", secure=secure, samesite="lax")


@router.get("/status", response_model=AuthStatusResponse)
def auth_status(request: Request) -> AuthStatusResponse:
    """Return workspace bootstrap and session status without failing when DB is unconfigured."""
    db_manager: DatabaseManager = request.app.state.db_manager
    try:
        db = db_manager.create_session()
    except DatabaseNotConfiguredError:
        return AuthStatusResponse(configured=False, bootstrapped=False, authenticated=False)

    try:
        state = repository.get_workspace_state(db)
        bootstrapped = bool(state and state.bootstrapped)
        raw_token = request.cookies.get(SESSION_COOKIE_NAME)
        resolved = resolve_active_session(db, raw_token)
        if resolved is None:
            return AuthStatusResponse(
                configured=True,
                bootstrapped=bootstrapped,
                authenticated=False,
            )
        _sess, user = resolved
        csrf_cookie = request.cookies.get(CSRF_COOKIE_NAME)
        return AuthStatusResponse(
            configured=True,
            bootstrapped=bootstrapped,
            authenticated=True,
            user=_to_public_user(user),
            csrf_token=csrf_cookie,
        )
    finally:
        db.close()


@router.post("/bootstrap", response_model=AuthSessionResponse, status_code=201)
def bootstrap(
    payload: BootstrapRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> AuthSessionResponse | JSONResponse:
    """One-time initial organization & administrator creation (fails closed with 409 after)."""
    limited = _check_bootstrap_rate(request)
    if limited is not None:
        return limited

    settings: Settings = request.app.state.settings
    try:
        issued = bootstrap_workspace(
            db,
            organization_name=payload.organization_name,
            organization_slug=payload.organization_slug,
            display_name=payload.display_name,
            email=payload.email,
            password=payload.password,
            user_agent=request.headers.get("User-Agent"),
        )
    except AuthError as err:
        return _error_response(request, err)

    _set_auth_cookies(response, issued, secure=settings.env == "prod")
    return AuthSessionResponse(
        authenticated=True,
        user=_to_public_user(issued.user),
        csrf_token=issued.raw_csrf_token,
    )


@router.post("/login", response_model=AuthSessionResponse)
def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> AuthSessionResponse | JSONResponse:
    """Sign in with email & password (Argon2id + lockout + rate limit + HttpOnly cookie)."""
    limited = _check_login_rate(request)
    if limited is not None:
        return limited

    settings: Settings = request.app.state.settings
    try:
        issued = authenticate_user(
            db,
            email=payload.email,
            password=payload.password,
            user_agent=request.headers.get("User-Agent"),
        )
    except AuthError as err:
        return _error_response(request, err)

    _set_auth_cookies(response, issued, secure=settings.env == "prod")
    return AuthSessionResponse(
        authenticated=True,
        user=_to_public_user(issued.user),
        csrf_token=issued.raw_csrf_token,
    )


@router.post("/logout")
def logout(
    request: Request,
    response: Response,
    auth: tuple[UserSession, User] = Depends(require_csrf),  # noqa: B008
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> dict[str, bool]:
    """Revoke current session and clear cookies (CSRF header required)."""
    session_record, _user = auth
    logout_session(db, session_record)
    settings: Settings = request.app.state.settings
    _clear_auth_cookies(response, secure=settings.env == "prod")
    return {"authenticated": False, "logged_out": True}


@router.get("/me", response_model=PublicUserResponse)
def me(
    auth: tuple[UserSession, User] = Depends(get_current_session),  # noqa: B008
) -> PublicUserResponse:
    """Return the authenticated analyst profile (never exposes hashes)."""
    _sess, user = auth
    return _to_public_user(user)
