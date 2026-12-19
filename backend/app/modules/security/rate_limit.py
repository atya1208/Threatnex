from __future__ import annotations

import math
import threading
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass

from fastapi import Request
from fastapi.responses import JSONResponse

from app.core.errors import build_error_payload
from app.core.logging import request_id_ctx


@dataclass(frozen=True)
class RateLimitResult:
    """Outcome of a single sliding-window rate-limit check."""

    allowed: bool
    limit: int
    remaining: int
    retry_after_seconds: int


class SlidingWindowRateLimiter:
    """Thread-safe, bounded in-memory sliding-window rate limiter (no Redis required)."""

    def __init__(
        self,
        *,
        max_requests: int = 60,
        window_seconds: float = 60.0,
        max_keys: int = 10_000,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if max_requests < 1:
            raise ValueError("max_requests must be >= 1")
        if window_seconds <= 0:
            raise ValueError("window_seconds must be > 0")
        if max_keys < 1:
            raise ValueError("max_keys must be >= 1")

        self._max_requests = max_requests
        self._window_seconds = window_seconds
        self._max_keys = max_keys
        self._clock = clock
        self._lock = threading.Lock()
        self._buckets: dict[str, deque[float]] = {}

    def _evict_stale(self, now: float) -> None:
        cutoff = now - self._window_seconds
        empty_keys: list[str] = []
        for key, timestamps in self._buckets.items():
            while timestamps and timestamps[0] <= cutoff:
                timestamps.popleft()
            if not timestamps:
                empty_keys.append(key)
        for key in empty_keys:
            del self._buckets[key]

    def check(self, key: str) -> RateLimitResult:
        """Record a request attempt for `key` and return whether it is permitted."""
        now = self._clock()
        cutoff = now - self._window_seconds
        with self._lock:
            bucket = self._buckets.get(key)
            if bucket is None:
                if len(self._buckets) >= self._max_keys:
                    self._evict_stale(now)
                if len(self._buckets) >= self._max_keys:
                    oldest_key = next(iter(self._buckets))
                    del self._buckets[oldest_key]
                bucket = deque()
                self._buckets[key] = bucket

            while bucket and bucket[0] <= cutoff:
                bucket.popleft()

            if len(bucket) >= self._max_requests:
                retry_after = max(1, math.ceil((bucket[0] + self._window_seconds) - now))
                return RateLimitResult(
                    allowed=False,
                    limit=self._max_requests,
                    remaining=0,
                    retry_after_seconds=retry_after,
                )

            bucket.append(now)
            remaining = max(0, self._max_requests - len(bucket))
            return RateLimitResult(
                allowed=True,
                limit=self._max_requests,
                remaining=remaining,
                retry_after_seconds=0,
            )

    def reset(self, key: str | None = None) -> None:
        """Clear rate-limit history for a single key or all keys."""
        with self._lock:
            if key is None:
                self._buckets.clear()
            else:
                self._buckets.pop(key, None)


def default_client_key(request: Request) -> str:
    """Derive a safe loopback/client key without trusting spoofable forwarding headers."""
    client_host = request.client.host if request.client else "unknown"
    return f"{client_host}:{request.url.path}"


def make_rate_limit_dependency(
    limiter: SlidingWindowRateLimiter,
    *,
    key_fn: Callable[[Request], str] = default_client_key,
) -> Callable[[Request], JSONResponse | None]:
    """Build a FastAPI route hook returning HTTP 429 JSONResponse when limit is exceeded."""

    def _check_rate_limit(request: Request) -> JSONResponse | None:
        result = limiter.check(key_fn(request))
        if result.allowed:
            request.state.rate_limit_remaining = result.remaining
            request.state.rate_limit_limit = result.limit
            return None

        request_id = getattr(request.state, "request_id", None) or request_id_ctx.get()
        payload = build_error_payload(
            code="RATE_LIMITED",
            message="Too many requests. Please wait before retrying.",
            request_id=request_id,
        )
        return JSONResponse(
            status_code=429,
            content=payload,
            headers={
                "Retry-After": str(result.retry_after_seconds),
                "X-RateLimit-Limit": str(result.limit),
                "X-RateLimit-Remaining": "0",
                "X-Request-ID": request_id,
            },
        )

    return _check_rate_limit
