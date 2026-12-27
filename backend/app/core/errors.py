from __future__ import annotations

import logging
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from sqlalchemy.exc import SQLAlchemyError
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.core.logging import request_id_ctx

logger = logging.getLogger("threatnex.errors")


def _resolve_request_id(request: Request) -> str:
    """Prefer request.state.request_id so outer ServerErrorMiddleware preserves ID."""
    state_id = getattr(request.state, "request_id", None)
    if isinstance(state_id, str) and state_id:
        return state_id
    return request_id_ctx.get()


def build_error_payload(code: str, message: str, request_id: str) -> dict[str, Any]:
    return {
        "error": {
            "code": code,
            "message": message,
            "request_id": request_id,
        }
    }


def register_exception_handlers(app: FastAPI) -> None:
    @app.exception_handler(StarletteHTTPException)
    async def http_exception_handler(request: Request, exc: StarletteHTTPException) -> JSONResponse:
        request_id = _resolve_request_id(request)
        code = "NOT_FOUND" if exc.status_code == 404 else f"HTTP_{exc.status_code}"
        message = (
            "The requested resource was not found."
            if exc.status_code == 404
            else "The request could not be completed."
        )
        return JSONResponse(
            status_code=exc.status_code,
            content=build_error_payload(code=code, message=message, request_id=request_id),
            headers={"X-Request-ID": request_id},
        )

    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        request_id = _resolve_request_id(request)
        return JSONResponse(
            status_code=422,
            content=build_error_payload(
                code="VALIDATION_ERROR",
                message="Request parameters failed validation.",
                request_id=request_id,
            ),
            headers={"X-Request-ID": request_id},
        )

    @app.exception_handler(SQLAlchemyError)
    async def database_exception_handler(request: Request, exc: SQLAlchemyError) -> JSONResponse:
        request_id = _resolve_request_id(request)
        token = request_id_ctx.set(request_id)
        try:
            logger.error(
                "database_exception",
                extra={
                    "event_data": {
                        "path": request.url.path,
                        "exception_type": type(exc).__name__,
                    }
                },
            )
        finally:
            request_id_ctx.reset(token)

        return JSONResponse(
            status_code=500,
            content=build_error_payload(
                code="INTERNAL_ERROR",
                message="A database error occurred while processing the request.",
                request_id=request_id,
            ),
            headers={"X-Request-ID": request_id},
        )

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
        request_id = _resolve_request_id(request)
        token = request_id_ctx.set(request_id)
        try:
            logger.error(
                "unhandled_exception",
                extra={
                    "event_data": {
                        "path": request.url.path,
                        "exception_type": type(exc).__name__,
                    }
                },
            )
        finally:
            request_id_ctx.reset(token)

        return JSONResponse(
            status_code=500,
            content=build_error_payload(
                code="INTERNAL_ERROR",
                message="An unexpected internal error occurred.",
                request_id=request_id,
            ),
            headers={"X-Request-ID": request_id},
        )
