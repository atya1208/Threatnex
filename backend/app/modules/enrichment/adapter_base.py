from __future__ import annotations

import json
import os
import re
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

import httpx

from app.modules.security.ssrf import (
    ResolverFn,
    SSRFBlockedError,
    default_dns_resolver,
    validate_outbound_url,
    validate_redirect_target,
)

ADAPTER_USER_AGENT = "THREATNEX/0.4"
DEFAULT_TIMEOUT_SECONDS = 8.0
DEFAULT_MAX_RETRIES = 1
DEFAULT_MAX_RESPONSE_BYTES = 1024 * 1024  # 1 MiB
CISA_KEV_MAX_BYTES = 4 * 1024 * 1024  # 4 MiB for KEV catalog JSON
MAX_REDIRECTS = 2
REDIRECT_STATUSES: frozenset[int] = frozenset({301, 302, 303, 307, 308})

ENV_VAR_NAME_RE = re.compile(r"^[A-Z][A-Z0-9_]{2,63}$")
_SECRET_PREFIXES: tuple[str, ...] = ("sk-", "AIza", "ghp_", "gho_", "xoxb-", "AKIA")

NORMALIZED_ADAPTER_STATUSES: frozenset[str] = frozenset(
    {
        "ok",
        "no_data",
        "unsupported",
        "timeout",
        "rate_limited",
        "quota_exhausted",
        "provider_error",
        "partial",
        "error",
        "ssrf_blocked",
    }
)


@dataclass(frozen=True)
class AdapterResult:
    """Immutable normalized output contract for all THREATNEX provider adapters."""

    adapter_key: str
    lookup_target: str
    status: str
    summary: str | None = None
    normalized_data: dict[str, object] = field(default_factory=dict)
    limitations: str | None = None
    epistemic_label: str = "source_claim"
    http_status: int | None = None
    duration_ms: int = 0
    error_summary: str | None = None


class AdapterFetchError(RuntimeError):
    def __init__(
        self,
        message: str,
        *,
        status_kind: str = "provider_error",
        http_status: int | None = None,
    ) -> None:
        super().__init__(message)
        self.status_kind = status_kind
        self.http_status = http_status


def validate_secret_env_var_name(raw: str | None) -> str | None:
    """Accept ONLY uppercase environment variable references — NEVER raw secrets."""
    if raw is None:
        return None
    cleaned = raw.strip()
    if not cleaned:
        return None
    if any(cleaned.startswith(prefix) for prefix in _SECRET_PREFIXES):
        raise ValueError("Raw API keys/tokens are forbidden; provide an uppercase env var name.")
    if " " in cleaned or "\t" in cleaned or "\n" in cleaned:
        raise ValueError("secret_env_var_name must not contain whitespace.")
    if len(cleaned) >= 40 and any(ch.islower() for ch in cleaned):
        raise ValueError(
            "Value appears to be a raw secret token, not an environment variable name."
        )
    if not ENV_VAR_NAME_RE.match(cleaned):
        raise ValueError(
            "secret_env_var_name must match ^[A-Z][A-Z0-9_]{2,63}$ (e.g., ABUSECH_AUTH_KEY)."
        )
    return cleaned


def resolve_secret_from_env(env_var_name: str | None) -> str | None:
    """Server-side runtime-only env lookup. Never return this value in API responses or logs."""
    if not env_var_name or not ENV_VAR_NAME_RE.match(env_var_name):
        return None
    value = os.environ.get(env_var_name, "").strip()
    return value or None


def is_secret_configured(auth_mode: str, env_var_name: str | None) -> bool:
    if auth_mode == "none":
        return True
    return resolve_secret_from_env(env_var_name) is not None


class BaseProviderAdapter(ABC):
    """Abstract contract for all P5+ intelligence & enrichment provider adapters."""

    adapter_key: str
    display_name: str
    allowlisted_hosts: frozenset[str]
    max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES

    @abstractmethod
    def lookup(
        self,
        target: str,
        *,
        transport: httpx.BaseTransport | None = None,
        resolver: ResolverFn = default_dns_resolver,
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
        max_retries: int = DEFAULT_MAX_RETRIES,
    ) -> AdapterResult:
        """Execute a bounded, SSRF-guarded lookup and return an immutable AdapterResult."""


def fetch_json_guarded(
    url: str,
    *,
    allowlisted_hosts: frozenset[str],
    transport: httpx.BaseTransport | None = None,
    resolver: ResolverFn = default_dns_resolver,
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
    max_retries: int = DEFAULT_MAX_RETRIES,
    max_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
    max_redirects: int = MAX_REDIRECTS,
    extra_headers: dict[str, str] | None = None,
) -> tuple[int, Any]:
    """Perform SSRF-guarded HTTPS GET returning (http_status, decoded_json)."""
    parsed = urlsplit(url)
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if parsed.scheme.lower() != "https" or host not in allowlisted_hosts:
        raise AdapterFetchError(
            "Provider endpoint is not in the adapter HTTPS host allowlist.",
            status_kind="ssrf_blocked",
        )

    try:
        validated = validate_outbound_url(url, resolver=resolver, resolve_dns=True)
    except SSRFBlockedError as exc:
        raise AdapterFetchError(f"SSRF blocked: {exc}", status_kind="ssrf_blocked") from None

    headers: dict[str, str] = {
        "User-Agent": ADAPTER_USER_AGENT,
        "Accept": "application/json",
    }
    if extra_headers:
        headers.update(extra_headers)

    attempts = max(1, min(int(max_retries) + 1, 4))
    last_err: AdapterFetchError | None = None

    for attempt in range(attempts):
        current_url = validated.url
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
                                raise AdapterFetchError(
                                    f"Redirect SSRF blocked: {exc}",
                                    status_kind="ssrf_blocked",
                                    http_status=resp.status_code,
                                ) from None
                            current_url = next_target.url
                            continue

                        if resp.status_code == 429:
                            raise AdapterFetchError(
                                "Provider rate limit / quota exhausted (HTTP 429).",
                                status_kind="quota_exhausted",
                                http_status=429,
                            )
                        if resp.status_code == 404:
                            raise AdapterFetchError(
                                "Provider returned no matching record (HTTP 404).",
                                status_kind="no_data",
                                http_status=404,
                            )
                        if resp.status_code >= 400:
                            raise AdapterFetchError(
                                f"Provider returned HTTP {resp.status_code}.",
                                status_kind="provider_error",
                                http_status=resp.status_code,
                            )

                        chunks: list[bytes] = []
                        total = 0
                        for chunk in resp.iter_bytes():
                            total += len(chunk)
                            if total > max_bytes:
                                raise AdapterFetchError(
                                    f"Provider response exceeded {max_bytes} byte limit.",
                                    status_kind="provider_error",
                                    http_status=resp.status_code,
                                )
                            chunks.append(chunk)

                        raw_text = b"".join(chunks).decode("utf-8", errors="replace").strip()
                        if not raw_text:
                            raise AdapterFetchError(
                                "Provider returned empty response body.",
                                status_kind="no_data",
                                http_status=resp.status_code,
                            )
                        try:
                            return resp.status_code, json.loads(raw_text)
                        except json.JSONDecodeError:
                            raise AdapterFetchError(
                                "Provider returned malformed JSON.",
                                status_kind="provider_error",
                                http_status=resp.status_code,
                            ) from None
            raise AdapterFetchError("Redirect limit exceeded.", status_kind="ssrf_blocked")
        except AdapterFetchError as exc:
            last_err = exc
            if exc.status_kind in ("no_data", "ssrf_blocked", "quota_exhausted"):
                raise
            if attempt + 1 >= attempts:
                raise
            time.sleep(0.05)
        except httpx.TimeoutException:
            last_err = AdapterFetchError("Provider request timed out.", status_kind="timeout")
            if attempt + 1 >= attempts:
                raise last_err from None
            time.sleep(0.05)
        except httpx.HTTPError as exc:
            last_err = AdapterFetchError(
                f"HTTP transport error: {type(exc).__name__}",
                status_kind="provider_error",
            )
            if attempt + 1 >= attempts:
                raise last_err from None
            time.sleep(0.05)

    assert last_err is not None
    raise last_err
