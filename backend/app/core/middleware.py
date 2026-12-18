from __future__ import annotations

import logging
import re
import time
from typing import Any
from uuid import uuid4

from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app.core.logging import request_id_ctx

REQUEST_ID_PATTERN = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
logger = logging.getLogger("threatnex.http")


def _extract_request_id(scope: Scope) -> str:
    """Return validated client X-Request-ID header or generate a fresh UUID4."""
    for raw_name, raw_value in scope.get("headers", ()):
        if raw_name.lower() == b"x-request-id":
            candidate = raw_value.decode("latin-1", errors="ignore").strip()
            if REQUEST_ID_PATTERN.match(candidate):
                return candidate
            break
    return str(uuid4())


class RequestContextMiddleware:
    """Pure ASGI middleware that binds X-Request-ID and logs HTTP requests safely.

    Implemented as pure ASGI middleware (rather than BaseHTTPMiddleware) so that:
    - ContextVar propagation and exception flow remain deterministic.
    - request_id is persisted on scope['state']['request_id'] so outer
      ServerErrorMiddleware exception handlers still return the exact request_id.
    - Unhandled exceptions emit a structured 500 error log with duration_ms before
      propagating, while request_id_ctx is always reset exactly once in finally.
    """

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        request_id = _extract_request_id(scope)
        state: dict[str, Any] = scope.setdefault("state", {})
        state["request_id"] = request_id

        token = request_id_ctx.set(request_id)
        started = time.perf_counter()
        status_code = 500
        header_value = request_id.encode("ascii")

        async def send_with_request_id(message: Message) -> None:
            nonlocal status_code
            if message["type"] == "http.response.start":
                status_code = int(message["status"])
                headers = list(message.get("headers", ()))
                if not any(name.lower() == b"x-request-id" for name, _ in headers):
                    headers.append((b"x-request-id", header_value))
                message = {**message, "headers": headers}
            await send(message)

        try:
            await self.app(scope, receive, send_with_request_id)
        except Exception as exc:
            duration_ms = round((time.perf_counter() - started) * 1000, 2)
            logger.error(
                "http_request_error",
                extra={
                    "event_data": {
                        "method": scope.get("method", "UNKNOWN"),
                        "path": scope.get("path", ""),
                        "status_code": 500,
                        "duration_ms": duration_ms,
                        "exception_type": type(exc).__name__,
                    }
                },
            )
            raise
        else:
            duration_ms = round((time.perf_counter() - started) * 1000, 2)
            logger.info(
                "http_request",
                extra={
                    "event_data": {
                        "method": scope.get("method", "UNKNOWN"),
                        "path": scope.get("path", ""),
                        "status_code": status_code,
                        "duration_ms": duration_ms,
                    }
                },
            )
        finally:
            request_id_ctx.reset(token)
