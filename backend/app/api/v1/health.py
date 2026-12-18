from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Request, status
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse

from app.core.config import Settings
from app.core.database import DatabaseHealthResult, DatabaseManager
from app.core.logging import request_id_ctx

router = APIRouter(prefix="/health", tags=["Health"])


def _utc_now() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _current_request_id(request: Request) -> str:
    state_id = getattr(request.state, "request_id", None)
    if isinstance(state_id, str) and state_id:
        return state_id
    return request_id_ctx.get()


@router.get("/live")
async def health_live(request: Request) -> dict[str, Any]:
    """Lightweight liveness check proving FastAPI is serving HTTP (no DB required)."""
    settings: Settings = request.app.state.settings
    return {
        "app": settings.app_name,
        "version": settings.app_version,
        "environment": settings.env,
        "status": "ok",
        "timestamp_utc": _utc_now(),
        "request_id": _current_request_id(request),
    }


@router.get("/ready")
async def health_ready(request: Request) -> JSONResponse:
    """Readiness check performing an actual PostgreSQL probe when DATABASE_URL is configured.

    States:
    - DATABASE_URL unset -> HTTP 200, checks.database = "not_configured"
    - DATABASE_URL set & SELECT 1 ok -> HTTP 200, status = "ready", checks.database = "connected"
    - DATABASE_URL set & connection fails -> HTTP 503, status = "not_ready",
      checks.database = "unavailable"
    """
    settings: Settings = request.app.state.settings
    db_manager: DatabaseManager = request.app.state.db_manager
    request_id = _current_request_id(request)

    db_result: DatabaseHealthResult = await run_in_threadpool(db_manager.check_connection)

    if db_result.status == "unavailable":
        http_status = status.HTTP_503_SERVICE_UNAVAILABLE
        overall_status = "not_ready"
    else:
        http_status = status.HTTP_200_OK
        overall_status = "ready"

    payload: dict[str, Any] = {
        "app": settings.app_name,
        "version": settings.app_version,
        "environment": settings.env,
        "status": overall_status,
        "checks": {
            "config": "ok",
            "database": db_result.status,
        },
        "database": db_result.to_dict(),
        "timestamp_utc": _utc_now(),
        "request_id": request_id,
    }
    return JSONResponse(
        status_code=http_status,
        content=payload,
        headers={"X-Request-ID": request_id},
    )
