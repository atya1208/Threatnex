from __future__ import annotations

import ipaddress
import re
import time
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote
from uuid import UUID

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.db.models import IOC, IOCEnrichmentRecord, IOCEnrichmentRun

_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$"
)

_DB_STATUS_MAP = {
    "ok": "ok",
    "no_data": "no_data",
    "unconfigured": "unsupported",
    "blocked_ssrf": "ssrf_blocked",
    "timeout": "timeout",
    "rate_limited": "rate_limited",
    "error": "provider_error",
}


def classify_shodan_indicator(raw: str) -> tuple[str, str]:
    """Validate and classify a Shodan target as `ipv4`, `ipv6`, or `domain`."""
    cleaned = raw.strip()
    if not cleaned:
        raise ValueError("Indicator cannot be empty.")
    try:
        ip_obj = ipaddress.ip_address(cleaned)
        return str(ip_obj), ("ipv4" if ip_obj.version == 4 else "ipv6")
    except ValueError:
        pass
    lowered = cleaned.lower().rstrip(".")
    if _DOMAIN_RE.match(lowered):
        return lowered, "domain"
    raise ValueError("Shodan lookup supports valid IPv4, IPv6, or domain indicators only.")


def is_blocked_shodan_ip(
    indicator: str,
    indicator_type: str,
    *,
    allow_private: bool = False,
) -> bool:
    """Return True if target IP is private, loopback, link-local, or non-routable."""
    if allow_private or indicator_type not in ("ipv4", "ipv6"):
        return False
    ip_obj = ipaddress.ip_address(indicator)
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
        or not ip_obj.is_global
    )


def redact_shodan_secret(text: str, api_key: str) -> str:
    """Redact raw and URL-encoded Shodan API keys from error/summary strings."""
    if not api_key:
        return text
    return text.replace(api_key, "[REDACTED]").replace(quote(api_key, safe=""), "[REDACTED]")


def build_shodan_url(indicator: str, indicator_type: str, api_key: str) -> tuple[str, str]:
    """Build canonical Shodan host or DNS resolve URL and lookup kind."""
    enc_target = quote(indicator, safe="")
    enc_key = quote(api_key, safe="")
    if indicator_type in ("ipv4", "ipv6"):
        return f"https://api.shodan.io/shodan/host/{enc_target}?key={enc_key}", "host"
    return f"https://api.shodan.io/dns/resolve?hostnames={enc_target}&key={enc_key}", "dns_resolve"


def parse_shodan_host_payload(
    body: dict[str, Any],
    api_key: str,
) -> tuple[list[int], list[str], list[str], list[str], str]:
    """Normalize a Shodan host JSON response into `(ports, hostnames, vulns, tags, summary)`."""
    ports = [int(p) for p in body.get("ports", []) if isinstance(p, int)]
    hostnames = [str(h) for h in body.get("hostnames", []) if isinstance(h, str)]
    vulns = [str(v) for v in body.get("vulns", []) if isinstance(v, str)]
    tags = [str(t) for t in body.get("tags", []) if isinstance(t, str)]
    org_name = redact_shodan_secret(str(body.get("org") or "Unknown org"), api_key)
    summary = f"Org: {org_name} · Ports: {len(ports)} · Vulns: {len(vulns)}"
    return ports, hostnames, vulns, tags, summary


def _persist_shodan_snapshot(
    db: Session,
    *,
    organization_id: UUID,
    actor_user_id: UUID | None,
    ioc_id: UUID,
    payload: dict[str, Any],
    started_at: datetime,
    finished_at: datetime,
    duration_ms: int,
) -> tuple[str, str]:
    ioc = db.execute(
        select(IOC).where(IOC.id == ioc_id, IOC.organization_id == organization_id)
    ).scalar_one_or_none()
    if ioc is None:
        raise LookupError("IOC not found in organization scope.")

    status_key = str(payload["status"])
    db_status = _DB_STATUS_MAP.get(status_key, "provider_error")
    safe_duration = max(0, duration_ms)

    succeeded = 1 if status_key == "ok" else 0
    no_data = 1 if status_key == "no_data" else 0
    unsupported = 1 if status_key == "unconfigured" else 0
    failed = 1 if status_key in ("blocked_ssrf", "timeout", "rate_limited", "error") else 0

    run = IOCEnrichmentRun(
        organization_id=organization_id,
        ioc_id=ioc.id,
        triggered_by_user_id=actor_user_id,
        providers_requested=["shodan"],
        status=db_status,
        succeeded_count=succeeded,
        no_data_count=no_data,
        unsupported_count=unsupported,
        failed_count=failed,
        duration_ms=safe_duration,
        started_at=started_at,
        finished_at=finished_at,
    )
    record = IOCEnrichmentRecord(
        organization_id=organization_id,
        ioc_id=ioc.id,
        triggered_by_user_id=actor_user_id,
        provider="shodan",
        lookup_target=str(payload["indicator"]),
        status=db_status,
        summary=str(payload.get("summary") or ""),
        normalized_data={
            "indicator_type": payload["indicator_type"],
            "ports": payload["ports"],
            "hostnames": payload["hostnames"],
            "vulns": payload["vulns"],
            "tags": payload["tags"],
            "provenance": payload["provenance"],
        },
        limitations=(
            "External Shodan observation; verify independently before attribution or blocking."
        ),
        epistemic_label="source_claim",
        http_status=payload.get("http_status"),
        duration_ms=safe_duration,
    )
    db.add(run)
    db.add(record)
    db.flush()
    return str(record.id), str(run.id)


def _base_response(
    *,
    indicator: str,
    indicator_type: str,
    status: str,
    summary: str,
    fetched_at: str,
    http_status: int | None = None,
    error_message: str | None = None,
    ports: list[int] | None = None,
    hostnames: list[str] | None = None,
    vulns: list[str] | None = None,
    tags: list[str] | None = None,
    provenance: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "provider": "shodan",
        "indicator": indicator,
        "indicator_type": indicator_type,
        "status": status,
        "ports": ports or [],
        "hostnames": hostnames or [],
        "vulns": vulns or [],
        "tags": tags or [],
        "summary": summary,
        "fetched_at": fetched_at,
        "provenance": provenance or {"source": "Shodan API", "mode": "live"},
        "http_status": http_status,
        "error_message": error_message,
        "record_id": None,
        "run_id": None,
    }


async def lookup_shodan_indicator(
    *,
    indicator: str,
    settings: Settings | None = None,
    organization_id: UUID | None = None,
    actor_user_id: UUID | None = None,
    ioc_id: UUID | None = None,
    db: Session | None = None,
    allow_private: bool = False,
    transport: httpx.AsyncBaseTransport | None = None,
) -> dict[str, Any]:
    """Run async SSRF-guarded Shodan host/DNS lookup with redaction and run/record persistence."""
    cfg = settings or Settings()
    normalized, indicator_type = classify_shodan_indicator(indicator)
    started_at = datetime.now(UTC)
    now_iso = started_at.isoformat()

    if is_blocked_shodan_ip(normalized, indicator_type, allow_private=allow_private):
        payload = _base_response(
            indicator=normalized,
            indicator_type=indicator_type,
            status="blocked_ssrf",
            summary="Blocked private, loopback, link-local, or non-routable IP target.",
            fetched_at=now_iso,
            error_message="Target IP is blocked by SSRF/OPSEC policy.",
        )
        if db is not None and organization_id is not None and ioc_id is not None:
            record_id, run_id = _persist_shodan_snapshot(
                db,
                organization_id=organization_id,
                actor_user_id=actor_user_id,
                ioc_id=ioc_id,
                payload=payload,
                started_at=started_at,
                finished_at=datetime.now(UTC),
                duration_ms=0,
            )
            payload["record_id"] = record_id
            payload["run_id"] = run_id
            db.commit()
        return payload

    api_key = cfg.shodan_api_key.get_secret_value().strip() if cfg.shodan_api_key else ""
    if not api_key:
        payload = _base_response(
            indicator=normalized,
            indicator_type=indicator_type,
            status="unconfigured",
            summary="SHODAN_API_KEY is not configured on the server.",
            fetched_at=now_iso,
            error_message="Shodan integration is unconfigured.",
            provenance={"source": "Shodan API", "mode": "unconfigured"},
        )
        if db is not None and organization_id is not None and ioc_id is not None:
            record_id, run_id = _persist_shodan_snapshot(
                db,
                organization_id=organization_id,
                actor_user_id=actor_user_id,
                ioc_id=ioc_id,
                payload=payload,
                started_at=started_at,
                finished_at=datetime.now(UTC),
                duration_ms=0,
            )
            payload["record_id"] = record_id
            payload["run_id"] = run_id
            db.commit()
        return payload

    url, lookup_kind = build_shodan_url(normalized, indicator_type, api_key)
    timeout = httpx.Timeout(cfg.enrichment_timeout_seconds)
    max_attempts = 1 + max(0, int(cfg.enrichment_max_retries))
    started = time.monotonic()

    last_status: int | None = None
    last_error = "Shodan lookup failed safely (details redacted)."
    last_state = "error"

    async with httpx.AsyncClient(
        timeout=timeout,
        follow_redirects=False,
        transport=transport,
    ) as client:
        for attempt in range(max_attempts):
            try:
                resp = await client.get(url, headers={"Accept": "application/json"})
                last_status = resp.status_code

                if resp.status_code == 200:
                    body = resp.json()
                    if not isinstance(body, dict):
                        last_state = "error"
                        last_error = "Shodan returned an unexpected response format."
                        break

                    if lookup_kind == "host":
                        ports, hostnames, vulns, tags, summary = parse_shodan_host_payload(
                            body, api_key
                        )
                    else:
                        resolved_ip = body.get(normalized)
                        ports = []
                        hostnames = [normalized]
                        vulns = []
                        tags = [str(resolved_ip)] if resolved_ip else []
                        summary = (
                            f"Resolved {normalized} -> {resolved_ip}"
                            if resolved_ip
                            else f"No DNS resolution returned for {normalized}."
                        )

                    payload = _base_response(
                        indicator=normalized,
                        indicator_type=indicator_type,
                        status="ok",
                        summary=summary,
                        fetched_at=now_iso,
                        http_status=200,
                        ports=ports,
                        hostnames=hostnames,
                        vulns=vulns,
                        tags=tags,
                        provenance={
                            "source": "Shodan API",
                            "endpoint_kind": lookup_kind,
                            "attempts": attempt + 1,
                        },
                    )
                    duration_ms = int((time.monotonic() - started) * 1000)
                    if db is not None and organization_id is not None and ioc_id is not None:
                        record_id, run_id = _persist_shodan_snapshot(
                            db,
                            organization_id=organization_id,
                            actor_user_id=actor_user_id,
                            ioc_id=ioc_id,
                            payload=payload,
                            started_at=started_at,
                            finished_at=datetime.now(UTC),
                            duration_ms=duration_ms,
                        )
                        payload["record_id"] = record_id
                        payload["run_id"] = run_id
                        db.commit()
                    return payload

                if resp.status_code == 404:
                    payload = _base_response(
                        indicator=normalized,
                        indicator_type=indicator_type,
                        status="no_data",
                        summary="No record found on Shodan.",
                        fetched_at=now_iso,
                        http_status=404,
                    )
                    duration_ms = int((time.monotonic() - started) * 1000)
                    if db is not None and organization_id is not None and ioc_id is not None:
                        record_id, run_id = _persist_shodan_snapshot(
                            db,
                            organization_id=organization_id,
                            actor_user_id=actor_user_id,
                            ioc_id=ioc_id,
                            payload=payload,
                            started_at=started_at,
                            finished_at=datetime.now(UTC),
                            duration_ms=duration_ms,
                        )
                        payload["record_id"] = record_id
                        payload["run_id"] = run_id
                        db.commit()
                    return payload

                if resp.status_code == 401:
                    last_state = "error"
                    last_error = "Shodan rejected credentials (HTTP 401; key redacted)."
                    break

                if resp.status_code == 429:
                    last_state = "rate_limited"
                    last_error = "Shodan rate limit reached (HTTP 429)."
                    break

                if resp.status_code >= 500:
                    last_state = "error"
                    last_error = f"Shodan upstream error (HTTP {resp.status_code})."
                    if attempt + 1 < max_attempts:
                        continue
                    break

                last_state = "error"
                last_error = f"Shodan returned HTTP {resp.status_code}."
                break
            except httpx.TimeoutException:
                last_state = "timeout"
                last_error = (
                    f"Shodan request timed out after {cfg.enrichment_timeout_seconds:.1f}s."
                )
                if attempt + 1 < max_attempts:
                    continue
                break
            except Exception:
                last_state = "error"
                last_error = "Shodan request failed safely (details redacted)."
                break

    safe_error = redact_shodan_secret(last_error, api_key)
    payload = _base_response(
        indicator=normalized,
        indicator_type=indicator_type,
        status=last_state,
        summary=safe_error,
        fetched_at=now_iso,
        http_status=last_status,
        error_message=safe_error,
    )
    duration_ms = int((time.monotonic() - started) * 1000)
    if db is not None and organization_id is not None and ioc_id is not None:
        record_id, run_id = _persist_shodan_snapshot(
            db,
            organization_id=organization_id,
            actor_user_id=actor_user_id,
            ioc_id=ioc_id,
            payload=payload,
            started_at=started_at,
            finished_at=datetime.now(UTC),
            duration_ms=duration_ms,
        )
        payload["record_id"] = record_id
        payload["run_id"] = run_id
        db.commit()
    return payload
