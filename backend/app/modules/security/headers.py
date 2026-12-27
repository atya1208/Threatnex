from __future__ import annotations

from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.requests import Request
from starlette.responses import Response
from starlette.types import ASGIApp

DEFAULT_API_CSP = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'"
DEFAULT_SPA_CSP = (
    "default-src 'self'; "
    "script-src 'self' 'unsafe-inline'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data: blob: https:; "
    "font-src 'self' data:; "
    "connect-src 'self' http: https:; "
    "worker-src 'self' blob:; "
    "frame-ancestors 'none'; "
    "base-uri 'self'"
)
DEV_DOCS_PATHS: frozenset[str] = frozenset(
    {"/docs", "/redoc", "/openapi.json", "/docs/oauth2-redirect"}
)


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Attach baseline HTTP security headers to every response (OWASP Top 10:2025-informed)."""

    def __init__(self, app: ASGIApp, *, env: str = "dev") -> None:
        super().__init__(app)
        self._env = env

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        response = await call_next(request)
        headers = response.headers

        headers.setdefault("X-Content-Type-Options", "nosniff")
        headers.setdefault("X-Frame-Options", "DENY")
        headers.setdefault("Referrer-Policy", "no-referrer")
        headers.setdefault(
            "Permissions-Policy",
            "camera=(), microphone=(), geolocation=(), payment=()",
        )
        headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
        headers.setdefault("Cross-Origin-Resource-Policy", "same-origin")

        path = request.url.path
        if self._env != "dev" or path not in DEV_DOCS_PATHS:
            if path == "/api" or path.startswith("/api/"):
                headers.setdefault("Content-Security-Policy", DEFAULT_API_CSP)
            else:
                headers.setdefault("Content-Security-Policy", DEFAULT_SPA_CSP)

        if self._env == "prod":
            headers.setdefault(
                "Strict-Transport-Security",
                "max-age=31536000; includeSubDomains",
            )

        return response
