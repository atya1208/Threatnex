from __future__ import annotations

import math
import threading
import time
from collections import deque
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network, ip_address, ip_network

from fastapi import Request
from fastapi.responses import JSONResponse

from app.core.errors import build_error_payload
from app.core.logging import request_id_ctx

IPAddress = IPv4Address | IPv6Address
IPNetwork = IPv4Network | IPv6Network


def parse_trusted_proxy_networks(
    raw: str | Iterable[str] | None,
) -> tuple[IPNetwork, ...]:
    """Parse an explicit allowlist of trusted reverse-proxy CIDRs (empty = trust none)."""
    if raw is None:
        return ()
    entries = raw.split(",") if isinstance(raw, str) else raw
    networks: list[IPNetwork] = []
    for entry in entries:
        cleaned = str(entry).strip()
        if not cleaned:
            continue
        networks.append(ip_network(cleaned, strict=False))
    return tuple(networks)


def _parse_ip(raw: str) -> IPAddress | None:
    cleaned = raw.strip()
    if not cleaned:
        return None
    # Strip optional IPv6 brackets and :port on IPv4
    if cleaned.startswith("[") and "]" in cleaned:
        cleaned = cleaned[1 : cleaned.index("]")]
    elif cleaned.count(":") == 1 and "." in cleaned:
        cleaned = cleaned.split(":", 1)[0]
    try:
        return ip_address(cleaned)
    except ValueError:
        return None


def _is_trusted_ip(addr: IPAddress, trusted_networks: tuple[IPNetwork, ...]) -> bool:
    return any(addr in net for net in trusted_networks)


def resolve_client_ip(
    request: Request,
    *,
    trusted_proxy_networks: tuple[IPNetwork, ...] = (),
) -> str:
    """Resolve client IP safely, trusting X-Forwarded-For ONLY from explicitly trusted proxies.

    Walks X-Forwarded-For right-to-left skipping trusted proxy hops so client-prepended
    spoofed addresses are ignored. Falls back to request.client.host on missing/malformed
    headers or when the immediate peer is not in trusted_proxy_networks.
    """
    peer_raw = request.client.host if request.client and request.client.host else ""
    if not peer_raw:
        return "unknown"

    peer_ip = _parse_ip(peer_raw)
    if peer_ip is None or not trusted_proxy_networks:
        return peer_raw

    if not _is_trusted_ip(peer_ip, trusted_proxy_networks):
        return str(peer_ip)

    xff = request.headers.get("x-forwarded-for", "")
    if not xff.strip():
        return str(peer_ip)

    hops = [part.strip() for part in xff.split(",") if part.strip()]
    for hop in reversed(hops):
        hop_ip = _parse_ip(hop)
        if hop_ip is None:
            # Malformed hop: stop trusting further left and fall back safely to peer IP.
            return str(peer_ip)
        if not _is_trusted_ip(hop_ip, trusted_proxy_networks):
            return str(hop_ip)

    return str(peer_ip)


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
    """Derive a safe client key honoring opt-in trusted proxy CIDRs from app settings."""
    app_obj = request.scope.get("app")
    settings = getattr(getattr(app_obj, "state", None), "settings", None)
    raw_cidrs = getattr(settings, "trusted_proxy_cidrs", "") if settings is not None else ""
    trusted = parse_trusted_proxy_networks(raw_cidrs) if raw_cidrs else ()
    client_ip = resolve_client_ip(request, trusted_proxy_networks=trusted)
    return f"{client_ip}:{request.url.path}"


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
