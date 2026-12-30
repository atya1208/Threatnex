from __future__ import annotations

from dataclasses import dataclass

import httpx

from app.modules.security.ssrf import (
    ResolverFn,
    SSRFBlockedError,
    default_dns_resolver,
    validate_outbound_url,
    validate_redirect_target,
)

USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 THREATNEX/2.4"
)
TIMEOUT_SECONDS = 8.0
MAX_RESPONSE_BYTES = 10 * 1024 * 1024  # 10 MiB hard cap (supports CISA KEV)
MAX_GOV_ADVISORY_BYTES = 110 * 1024 * 1024  # 12 MiB cap for trusted cert_advisory/gov feeds
MAX_REDIRECTS = 5
REDIRECT_STATUSES: frozenset[int] = frozenset({301, 302, 303, 307, 308})


class FeedFetchError(RuntimeError):
    """Raised when a safe outbound fetch fails (timeout, size cap, HTTP error, SSRF)."""

    def __init__(
        self,
        message: str,
        *,
        status_kind: str = "error",
        http_status: int | None = None,
    ) -> None:
        super().__init__(message)
        self.status_kind = status_kind
        self.http_status = http_status


@dataclass(frozen=True)
class FetchedFeedPayload:
    final_url: str
    http_status: int
    content_type: str | None
    body: bytes


def fetch_feed_safely(
    url: str,
    *,
    transport: httpx.BaseTransport | None = None,
    resolver: ResolverFn = default_dns_resolver,
    timeout_seconds: float = TIMEOUT_SECONDS,
    max_bytes: int = MAX_RESPONSE_BYTES,
    max_redirects: int = MAX_REDIRECTS,
    etag: str | None = None,
    if_modified_since: str | None = None,
) -> FetchedFeedPayload:
    """Fetch a remote feed with manual SSRF-validated redirects, timeout, and size cap."""
    try:
        validated = validate_outbound_url(url, resolver=resolver, resolve_dns=True)
    except SSRFBlockedError as exc:
        raise FeedFetchError(f"SSRF blocked: {exc}", status_kind="ssrf_blocked") from None

    current_url = validated.url
    headers = {
        "User-Agent": USER_AGENT,
        "Accept": (
            "application/rss+xml, application/atom+xml, application/xml, "
            "text/xml;q=0.9, application/json;q=0.8, text/plain;q=0.7, */*;q=0.5"
        ),
    }
    if etag:
        headers["If-None-Match"] = etag
    if if_modified_since:
        headers["If-Modified-Since"] = if_modified_since

    try:
        with httpx.Client(
            transport=transport,
            follow_redirects=False,
            timeout=httpx.Timeout(timeout_seconds),
        ) as client:
            for hop in range(max_redirects + 1):
                with client.stream("GET", current_url, headers=headers) as resp:
                    if resp.status_code in REDIRECT_STATUSES:
                        location = resp.headers.get("Location") or ""
                        try:
                            next_target = validate_redirect_target(
                                current_url,
                                location,
                                hop_count=hop,
                                max_redirects=max_redirects,
                                resolver=resolver,
                            )
                        except SSRFBlockedError as exc:
                            raise FeedFetchError(
                                f"Redirect SSRF blocked: {exc}",
                                status_kind="ssrf_blocked",
                                http_status=resp.status_code,
                            ) from None
                        current_url = next_target.url
                        continue

                    if resp.status_code == 429:
                        raise FeedFetchError(
                            "Source rate limited request (HTTP 429).",
                            status_kind="rate_limited",
                            http_status=429,
                        )
                    if resp.status_code >= 400:
                        raise FeedFetchError(
                            f"Source returned HTTP {resp.status_code}.",
                            status_kind="error",
                            http_status=resp.status_code,
                        )

                    chunks: list[bytes] = []
                    total = 0
                    for chunk in resp.iter_bytes():
                        total += len(chunk)
                        if total > max_bytes:
                            raise FeedFetchError(
                                f"Feed response exceeded {max_bytes} byte limit.",
                                status_kind="error",
                                http_status=resp.status_code,
                            )
                        chunks.append(chunk)

                    return FetchedFeedPayload(
                        final_url=current_url,
                        http_status=resp.status_code,
                        content_type=resp.headers.get("Content-Type"),
                        body=b"".join(chunks),
                    )
    except FeedFetchError:
        raise
    except httpx.TimeoutException:
        raise FeedFetchError("Feed fetch timed out.", status_kind="error") from None
    except httpx.HTTPError as exc:
        raise FeedFetchError(
            f"HTTP transport error: {type(exc).__name__}",
            status_kind="error",
        ) from None

    raise FeedFetchError("Redirect limit exceeded.", status_kind="ssrf_blocked")
