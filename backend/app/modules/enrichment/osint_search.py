from __future__ import annotations

import ipaddress
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import UTC, datetime
from urllib.parse import quote, urlsplit
from uuid import UUID

import httpx

from app.modules.enrichment.adapter_base import resolve_secret_from_env
from app.modules.enrichment.shodan_service import (
    build_shodan_url,
    is_blocked_shodan_ip,
    parse_shodan_host_payload,
    redact_shodan_secret,
)
from app.modules.ioc_imports.parser import infer_ioc_type
from app.modules.iocs.validator import (
    IOCValidationError,
    validate_and_normalize_ioc,
)
from app.modules.security.ssrf import SSRFBlockedError, validate_outbound_url

DEFAULT_OSINT_TIMEOUT_SECONDS = 5.0
DEFAULT_OSINT_CACHE_TTL_SECONDS = 3600.0
_INTERNAL_SUFFIXES = (".local", ".internal", ".localhost", ".lan")


@dataclass(frozen=True)
class OsintEngineSpec:
    id: str
    display_name: str
    env_var_name: str | None
    supported_types: tuple[str, ...]
    ttl_seconds: float = DEFAULT_OSINT_CACHE_TTL_SECONDS
    requires_key: bool = True


OSINT_ENGINES: tuple[OsintEngineSpec, ...] = (
    OsintEngineSpec(
        id="virustotal",
        display_name="VirusTotal",
        env_var_name="VT_API_KEY",
        supported_types=("ipv4", "ipv6", "domain", "url", "md5", "sha1", "sha256"),
    ),
    OsintEngineSpec(
        id="abuseipdb",
        display_name="AbuseIPDB",
        env_var_name="ABUSEIPDB_API_KEY",
        supported_types=("ipv4", "ipv6"),
    ),
    OsintEngineSpec(
        id="otx",
        display_name="AlienVault OTX",
        env_var_name="OTX_API_KEY",
        supported_types=("ipv4", "ipv6", "domain", "md5", "sha1", "sha256"),
    ),
    OsintEngineSpec(
        id="urlscan",
        display_name="URLScan.io",
        env_var_name="URLSCAN_API_KEY",
        supported_types=("domain", "url"),
        requires_key=False,
    ),
    OsintEngineSpec(
        id="malwarebazaar",
        display_name="MalwareBazaar",
        env_var_name="ABUSECH_AUTH_KEY",
        supported_types=("md5", "sha1", "sha256"),
        requires_key=False,
    ),
    OsintEngineSpec(
        id="threatfox",
        display_name="ThreatFox",
        env_var_name="ABUSECH_AUTH_KEY",
        supported_types=("ipv4", "domain", "url", "md5", "sha1", "sha256"),
        requires_key=False,
    ),
    OsintEngineSpec(
        id="shodan",
        display_name="Shodan",
        env_var_name="SHODAN_API_KEY",
        supported_types=("ipv4", "ipv6"),
    ),
)

ENGINE_BY_ID: dict[str, OsintEngineSpec] = {e.id: e for e in OSINT_ENGINES}


@dataclass(frozen=True)
class OsintEngineResult:
    provider: str
    display_name: str
    configured: bool
    status: str  # ok|no_data|not_configured|unsupported|blocked_opsec|rate_limited|timeout|error
    verdict: str  # malicious|suspicious|benign|unknown
    malicious_count: int | None
    summary: str
    pivot_url: str | None
    cached: bool
    observed_at: str
    tags: list[str] = field(default_factory=list)


_CACHE_LOCK = threading.Lock()
_CACHE: dict[tuple[str, str, str, str], tuple[float, OsintEngineResult]] = {}


def clear_osint_cache() -> None:
    """Clear in-memory OSINT TTL cache (primarily for tests)."""
    with _CACHE_LOCK:
        _CACHE.clear()


def _pivot_url(provider: str, ioc_type: str, value: str) -> str:
    enc = quote(value, safe="")
    if provider == "virustotal":
        if ioc_type in ("ipv4", "ipv6"):
            return f"https://www.virustotal.com/gui/ip-address/{enc}"
        if ioc_type == "domain":
            return f"https://www.virustotal.com/gui/domain/{enc}"
        if ioc_type == "url":
            return f"https://www.virustotal.com/gui/search/{enc}"
        return f"https://www.virustotal.com/gui/file/{enc}"
    if provider == "abuseipdb":
        return f"https://www.abuseipdb.com/check/{enc}"
    if provider == "otx":
        if ioc_type in ("ipv4", "ipv6"):
            return f"https://otx.alienvault.com/indicator/ip/{enc}"
        if ioc_type == "domain":
            return f"https://otx.alienvault.com/indicator/domain/{enc}"
        return f"https://otx.alienvault.com/indicator/file/{enc}"
    if provider == "urlscan":
        return f"https://urlscan.io/search/#{enc}"
    if provider == "malwarebazaar":
        return f"https://bazaar.abuse.ch/sample/{enc}/"
    if provider == "threatfox":
        return "https://threatfox.abuse.ch/browse/"
    return f"https://www.shodan.io/host/{enc}"


def _is_opsec_blocked_target(ioc_type: str, normalized: str) -> str | None:
    if ioc_type in ("ipv4", "ipv6"):
        addr = ipaddress.ip_address(normalized)
        if not addr.is_global:
            return "Private, loopback, link-local, or reserved IP blocked by OPSEC gate."
    elif ioc_type == "domain":
        if normalized.endswith(_INTERNAL_SUFFIXES):
            return "Internal hostname blocked by OPSEC gate."
    elif ioc_type == "url":
        host = (urlsplit(normalized).hostname or "").lower()
        if host.endswith(_INTERNAL_SUFFIXES):
            return "Internal URL host blocked by OPSEC gate."
        try:
            addr = ipaddress.ip_address(host)
            if not addr.is_global:
                return "URL with private/non-routable IP blocked by OPSEC gate."
        except ValueError:
            pass
    return None


def list_osint_engine_statuses() -> list[dict[str, object]]:
    """Return engine availability metadata WITHOUT ever exposing raw key values."""
    out: list[dict[str, object]] = []
    for spec in OSINT_ENGINES:
        has_key = resolve_secret_from_env(spec.env_var_name) is not None
        configured = has_key or not spec.requires_key
        out.append(
            {
                "id": spec.id,
                "display_name": spec.display_name,
                "env_var_name": spec.env_var_name,
                "requires_key": spec.requires_key,
                "configured": configured,
                "supported_types": list(spec.supported_types),
                "ttl_seconds": int(spec.ttl_seconds),
            }
        )
    return out


def _safe_http_get_json(
    url: str,
    *,
    headers: dict[str, str] | None = None,
    transport: httpx.BaseTransport | None = None,
    timeout_seconds: float = DEFAULT_OSINT_TIMEOUT_SECONDS,
) -> tuple[int, dict[str, object] | None, str | None]:
    try:
        safe = validate_outbound_url(url, resolve_dns=(transport is None))
    except SSRFBlockedError as exc:
        return 0, None, f"ssrf_blocked:{exc}"
    with httpx.Client(
        timeout=httpx.Timeout(timeout_seconds),
        follow_redirects=False,
        transport=transport,
    ) as client:
        resp = client.get(safe.url, headers=headers or {})
        if resp.status_code == 429:
            return 429, None, "rate_limited"
        if resp.status_code == 404:
            return 404, None, None
        if resp.status_code >= 400:
            return resp.status_code, None, f"http_{resp.status_code}"
        try:
            body = resp.json()
            return resp.status_code, body if isinstance(body, dict) else None, None
        except ValueError:
            return resp.status_code, None, "invalid_json"


def _query_single_engine(
    spec: OsintEngineSpec,
    *,
    org_id: UUID,
    ioc_type: str,
    normalized: str,
    force_refresh: bool,
    transport: httpx.BaseTransport | None,
    timeout_seconds: float,
) -> OsintEngineResult:
    now_iso = datetime.now(UTC).isoformat()
    if ioc_type not in spec.supported_types:
        return OsintEngineResult(
            provider=spec.id,
            display_name=spec.display_name,
            configured=True,
            status="unsupported",
            verdict="unknown",
            malicious_count=None,
            summary=f"{spec.display_name} does not support {ioc_type} lookups.",
            pivot_url=None,
            cached=False,
            observed_at=now_iso,
        )

    api_key = resolve_secret_from_env(spec.env_var_name)
    pivot = _pivot_url(spec.id, ioc_type, normalized)
    if spec.requires_key and not api_key:
        return OsintEngineResult(
            provider=spec.id,
            display_name=spec.display_name,
            configured=False,
            status="not_configured",
            verdict="unknown",
            malicious_count=None,
            summary=f"Set {spec.env_var_name} in backend environment to enable live lookups.",
            pivot_url=pivot,
            cached=False,
            observed_at=now_iso,
        )

    cache_key = (str(org_id), spec.id, ioc_type, normalized)
    now_mono = time.monotonic()
    if not force_refresh:
        with _CACHE_LOCK:
            hit = _CACHE.get(cache_key)
            if hit is not None and hit[0] > now_mono:
                prev = hit[1]
                return OsintEngineResult(
                    provider=prev.provider,
                    display_name=prev.display_name,
                    configured=prev.configured,
                    status=prev.status,
                    verdict=prev.verdict,
                    malicious_count=prev.malicious_count,
                    summary=prev.summary,
                    pivot_url=prev.pivot_url,
                    cached=True,
                    observed_at=prev.observed_at,
                    tags=list(prev.tags),
                )

    try:
        status_code: int
        body: dict[str, object] | None
        err: str | None
        if spec.id == "virustotal":
            seg = (
                "ip_addresses"
                if ioc_type in ("ipv4", "ipv6")
                else "domains"
                if ioc_type == "domain"
                else "files"
            )
            url = f"https://www.virustotal.com/api/v3/{seg}/{quote(normalized, safe='')}"
            if ioc_type == "url":
                return OsintEngineResult(
                    provider=spec.id,
                    display_name=spec.display_name,
                    configured=True,
                    status="ok",
                    verdict="unknown",
                    malicious_count=None,
                    summary="Open VirusTotal search pivot for full URL report.",
                    pivot_url=pivot,
                    cached=False,
                    observed_at=now_iso,
                )
            status_code, body, err = _safe_http_get_json(
                url,
                headers={"x-apikey": api_key or ""},
                transport=transport,
                timeout_seconds=timeout_seconds,
            )
            if err is None and body:
                attrs = (
                    (body.get("data") or {}).get("attributes")
                    if isinstance(body.get("data"), dict)
                    else {}
                )  # type: ignore[union-attr]
                stats = attrs.get("last_analysis_stats") if isinstance(attrs, dict) else {}
                mal = int(stats.get("malicious") or 0) if isinstance(stats, dict) else 0
                susp = int(stats.get("suspicious") or 0) if isinstance(stats, dict) else 0
                verdict = "malicious" if mal > 0 else "suspicious" if susp > 0 else "benign"
                res = OsintEngineResult(
                    provider=spec.id,
                    display_name=spec.display_name,
                    configured=True,
                    status="ok",
                    verdict=verdict,
                    malicious_count=mal,
                    summary=f"VT stats: {mal} malicious, {susp} suspicious.",
                    pivot_url=pivot,
                    cached=False,
                    observed_at=now_iso,
                )
                with _CACHE_LOCK:
                    _CACHE[cache_key] = (now_mono + spec.ttl_seconds, res)
                return res
        elif spec.id == "abuseipdb":
            url = f"https://api.abuseipdb.com/api/v2/check?ipAddress={quote(normalized, safe='')}"
            status_code, body, err = _safe_http_get_json(
                url,
                headers={"Key": api_key or "", "Accept": "application/json"},
                transport=transport,
                timeout_seconds=timeout_seconds,
            )
            if err is None and body and isinstance(body.get("data"), dict):
                data = body["data"]
                score = int(data.get("abuseConfidenceScore") or 0)
                verdict = "malicious" if score >= 50 else "suspicious" if score >= 15 else "benign"
                res = OsintEngineResult(
                    provider=spec.id,
                    display_name=spec.display_name,
                    configured=True,
                    status="ok",
                    verdict=verdict,
                    malicious_count=int(data.get("totalReports") or 0),
                    summary=f"Abuse confidence {score}% ({data.get('isp') or 'ISP unknown'}).",
                    pivot_url=pivot,
                    cached=False,
                    observed_at=now_iso,
                )
                with _CACHE_LOCK:
                    _CACHE[cache_key] = (now_mono + spec.ttl_seconds, res)
                return res
        elif spec.id == "otx":
            section = (
                "IPv4"
                if ioc_type == "ipv4"
                else "IPv6"
                if ioc_type == "ipv6"
                else "domain"
                if ioc_type == "domain"
                else "file"
            )
            enc = quote(normalized, safe="")
            url = f"https://otx.alienvault.com/api/v1/indicators/{section}/{enc}/general"
            status_code, body, err = _safe_http_get_json(
                url,
                headers={"X-OTX-API-KEY": api_key or ""},
                transport=transport,
                timeout_seconds=timeout_seconds,
            )
            if err is None and body:
                pulse_info = (
                    body.get("pulse_info") if isinstance(body.get("pulse_info"), dict) else {}
                )
                count = int(pulse_info.get("count") or 0)
                verdict = "malicious" if count >= 3 else "suspicious" if count > 0 else "unknown"
                res = OsintEngineResult(
                    provider=spec.id,
                    display_name=spec.display_name,
                    configured=True,
                    status="ok",
                    verdict=verdict,
                    malicious_count=count,
                    summary=f"{count} OTX threat pulse(s) referencing indicator.",
                    pivot_url=pivot,
                    cached=False,
                    observed_at=now_iso,
                )
                with _CACHE_LOCK:
                    _CACHE[cache_key] = (now_mono + spec.ttl_seconds, res)
                return res
        elif spec.id == "urlscan":
            url = f"https://urlscan.io/api/v1/search/?q=domain:{quote(normalized, safe='')}&size=5"
            hdrs = {"API-Key": api_key} if api_key else {}
            status_code, body, err = _safe_http_get_json(
                url,
                headers=hdrs,
                transport=transport,
                timeout_seconds=timeout_seconds,
            )
            if err is None and body:
                total = int(body.get("total") or 0)
                res = OsintEngineResult(
                    provider=spec.id,
                    display_name=spec.display_name,
                    configured=True,
                    status="ok" if total > 0 else "no_data",
                    verdict="unknown",
                    malicious_count=None,
                    summary=f"{total} public URLScan.io capture(s) found.",
                    pivot_url=pivot,
                    cached=False,
                    observed_at=now_iso,
                )
                with _CACHE_LOCK:
                    _CACHE[cache_key] = (now_mono + spec.ttl_seconds, res)
                return res
        elif spec.id == "shodan":
            if is_blocked_shodan_ip(normalized, ioc_type):
                return OsintEngineResult(
                    provider=spec.id,
                    display_name=spec.display_name,
                    configured=True,
                    status="blocked_opsec",
                    verdict="unknown",
                    malicious_count=None,
                    summary="Blocked private, loopback, link-local, or non-routable IP target.",
                    pivot_url=pivot,
                    cached=False,
                    observed_at=now_iso,
                )
            url, _kind = build_shodan_url(normalized, ioc_type, api_key or "")
            status_code, body, err = _safe_http_get_json(
                url,
                transport=transport,
                timeout_seconds=timeout_seconds,
            )
            if err is None and body:
                ports, _hostnames, _vulns, tags, summary = parse_shodan_host_payload(
                    body, api_key or ""
                )
                res = OsintEngineResult(
                    provider=spec.id,
                    display_name=spec.display_name,
                    configured=True,
                    status="ok",
                    verdict="unknown",
                    malicious_count=None,
                    summary=summary,
                    pivot_url=pivot,
                    cached=False,
                    observed_at=now_iso,
                    tags=tags or [str(p) for p in ports[:8]],
                )
                with _CACHE_LOCK:
                    _CACHE[cache_key] = (now_mono + spec.ttl_seconds, res)
                return res
            if err is not None:
                err = redact_shodan_secret(err, api_key or "")
        else:
            # MalwareBazaar / ThreatFox POST-style APIs: return safe pivot URL unless configured.
            return OsintEngineResult(
                provider=spec.id,
                display_name=spec.display_name,
                configured=bool(api_key),
                status="ok" if api_key else "not_configured",
                verdict="unknown",
                malicious_count=None,
                summary=f"Pivot ready for {spec.display_name} (external lookup).",
                pivot_url=pivot,
                cached=False,
                observed_at=now_iso,
            )

        if err == "rate_limited":
            return OsintEngineResult(
                provider=spec.id,
                display_name=spec.display_name,
                configured=True,
                status="rate_limited",
                verdict="unknown",
                malicious_count=None,
                summary="Provider rate limit (HTTP 429) reached; try again later.",
                pivot_url=pivot,
                cached=False,
                observed_at=now_iso,
            )
        if status_code == 404:
            res = OsintEngineResult(
                provider=spec.id,
                display_name=spec.display_name,
                configured=True,
                status="no_data",
                verdict="unknown",
                malicious_count=0,
                summary="No record found on provider.",
                pivot_url=pivot,
                cached=False,
                observed_at=now_iso,
            )
            with _CACHE_LOCK:
                _CACHE[cache_key] = (now_mono + spec.ttl_seconds, res)
            return res
        return OsintEngineResult(
            provider=spec.id,
            display_name=spec.display_name,
            configured=True,
            status="error",
            verdict="unknown",
            malicious_count=None,
            summary=f"Provider returned error ({err or f'http_{status_code}'}).",
            pivot_url=pivot,
            cached=False,
            observed_at=now_iso,
        )
    except httpx.TimeoutException:
        return OsintEngineResult(
            provider=spec.id,
            display_name=spec.display_name,
            configured=True,
            status="timeout",
            verdict="unknown",
            malicious_count=None,
            summary=f"Request timed out after {timeout_seconds:.1f}s.",
            pivot_url=pivot,
            cached=False,
            observed_at=now_iso,
        )
    except Exception:
        # Never leak raw exception strings that could contain query-param API keys (e.g., Shodan)
        return OsintEngineResult(
            provider=spec.id,
            display_name=spec.display_name,
            configured=True,
            status="error",
            verdict="unknown",
            malicious_count=None,
            summary="Provider lookup failed safely (details redacted).",
            pivot_url=pivot,
            cached=False,
            observed_at=now_iso,
        )


def run_unified_osint_search(
    *,
    org_id: UUID,
    indicator: str,
    providers: list[str] | None = None,
    tlp: str = "tlp_amber",
    force_refresh: bool = False,
    transport: httpx.BaseTransport | None = None,
    timeout_seconds: float = DEFAULT_OSINT_TIMEOUT_SECONDS,
) -> dict[str, object]:
    """Run concurrent multi-engine OSINT search with OPSEC gate, TTL cache & error isolation."""
    raw = indicator.strip()
    if not raw:
        raise ValueError("Indicator cannot be empty.")

    try:
        detected_type = infer_ioc_type(raw)
        norm = validate_and_normalize_ioc(detected_type, raw)
    except IOCValidationError as exc:
        raise ValueError(str(exc)) from None

    selected_specs = [
        ENGINE_BY_ID[pid]
        for pid in (providers or [e.id for e in OSINT_ENGINES])
        if pid in ENGINE_BY_ID
    ]
    if not selected_specs:
        selected_specs = list(OSINT_ENGINES)

    now_iso = datetime.now(UTC).isoformat()
    norm_tlp = tlp.strip().lower()
    opsec_reason: str | None = None
    if norm_tlp == "tlp_red":
        opsec_reason = "Outbound lookup blocked for TLP:RED indicator by OPSEC policy."
    else:
        opsec_reason = _is_opsec_blocked_target(norm.ioc_type, norm.normalized_value)

    if opsec_reason is not None:
        results = [
            OsintEngineResult(
                provider=spec.id,
                display_name=spec.display_name,
                configured=resolve_secret_from_env(spec.env_var_name) is not None
                or not spec.requires_key,
                status="blocked_opsec",
                verdict="unknown",
                malicious_count=None,
                summary=opsec_reason,
                pivot_url=None,
                cached=False,
                observed_at=now_iso,
            )
            for spec in selected_specs
        ]
    else:
        with ThreadPoolExecutor(max_workers=len(selected_specs)) as pool:
            futures = [
                pool.submit(
                    _query_single_engine,
                    spec,
                    org_id=org_id,
                    ioc_type=norm.ioc_type,
                    normalized=norm.normalized_value,
                    force_refresh=force_refresh,
                    transport=transport,
                    timeout_seconds=timeout_seconds,
                )
                for spec in selected_specs
            ]
            results = [f.result() for f in futures]

    return {
        "ioc_type": norm.ioc_type,
        "defanged_value": norm.defanged_value,
        "normalized_value": norm.normalized_value,
        "tlp": norm_tlp,
        "opsec_blocked": opsec_reason is not None,
        "opsec_reason": opsec_reason,
        "results": [
            {
                "provider": r.provider,
                "display_name": r.display_name,
                "configured": r.configured,
                "status": r.status,
                "verdict": r.verdict,
                "malicious_count": r.malicious_count,
                "summary": r.summary,
                "pivot_url": r.pivot_url,
                "cached": r.cached,
                "observed_at": r.observed_at,
                "tags": r.tags,
            }
            for r in results
        ],
    }
