from __future__ import annotations

import ipaddress
import json
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import quote, urlsplit

import httpx

from app.modules.enrichment.adapter_base import AdapterResult, BaseProviderAdapter
from app.modules.security.ssrf import (
    ResolverFn,
    SSRFBlockedError,
    default_dns_resolver,
    is_blocked_ip,
    validate_outbound_url,
    validate_redirect_target,
)

USER_AGENT = "THREATNEX/0.3"
TIMEOUT_SECONDS = 8.0
MAX_RESPONSE_BYTES = 1024 * 1024  # 1 MiB hard cap
MAX_REDIRECTS = 2
DEFAULT_TTL_HOURS = 24
REDIRECT_STATUSES: frozenset[int] = frozenset({301, 302, 303, 307, 308})
ALLOWLISTED_INITIAL_HOSTS: frozenset[str] = frozenset({"dns.google", "rdap.org", "crt.sh"})

ALL_PROVIDERS: tuple[str, ...] = (
    "dns_doh",
    "reverse_dns",
    "rdap",
    "asn_geo_cymru",
    "tls_ct_crtsh",
)

NON_ROUTABLE_LIMITATION = "Non-routable internal IP is never sent to external enrichment providers."
HASH_UNSUPPORTED_LIMITATION = (
    "No zero-key free provider configured for hash enrichment; unknown does not imply benign."
)


@dataclass(frozen=True)
class ProviderSpec:
    id: str
    display_name: str
    supported_ioc_types: tuple[str, ...]
    opsec_mode: str
    ttl_hours: int
    zero_key: bool
    endpoint_hint: str
    limitations: str


PROVIDER_CATALOG: tuple[ProviderSpec, ...] = (
    ProviderSpec(
        id="dns_doh",
        display_name="DNS-over-HTTPS (dns.google)",
        supported_ioc_types=("domain", "url", "email"),
        opsec_mode="Passive DNS-over-HTTPS JSON query (no direct target contact)",
        ttl_hours=DEFAULT_TTL_HOURS,
        zero_key=True,
        endpoint_hint="https://dns.google/resolve",
        limitations=(
            "Returns public resolver records (A, AAAA, MX, NS, TXT) as observed by Google DNS; "
            "for URL/email indicators only the extracted domain is queried."
        ),
    ),
    ProviderSpec(
        id="reverse_dns",
        display_name="Reverse DNS PTR (DoH)",
        supported_ioc_types=("ipv4", "ipv6"),
        opsec_mode="Passive PTR query via DNS-over-HTTPS (public routable IPs only)",
        ttl_hours=DEFAULT_TTL_HOURS,
        zero_key=True,
        endpoint_hint="https://dns.google/resolve (in-addr.arpa / ip6.arpa)",
        limitations=(
            "Many legitimate and malicious IPs lack PTR records; "
            "missing PTR does not imply benignity or malice."
        ),
    ),
    ProviderSpec(
        id="rdap",
        display_name="RDAP Registration (rdap.org)",
        supported_ioc_types=("ipv4", "ipv6", "domain", "url", "email"),
        opsec_mode="Passive RFC 9083 RDAP bootstrap lookup (redirects SSRF-validated)",
        ttl_hours=DEFAULT_TTL_HOURS,
        zero_key=True,
        endpoint_hint="https://rdap.org/ip|domain/...",
        limitations=(
            "WHOIS/RDAP fields may be privacy-redacted or incomplete depending on TLD/RIR. "
            "For URL/email only the extracted host/domain is queried."
        ),
    ),
    ProviderSpec(
        id="asn_geo_cymru",
        display_name="Team Cymru BGP/ASN (DoH TXT)",
        supported_ioc_types=("ipv4", "ipv6"),
        opsec_mode="Passive BGP origin TXT lookup via DNS-over-HTTPS (public IPs only)",
        ttl_hours=DEFAULT_TTL_HOURS,
        zero_key=True,
        endpoint_hint="origin[6].asn.cymru.com & asn.cymru.com",
        limitations=(
            "Country-level RIR/BGP scope only; no city-level GeoIP or hosting reputation "
            "is provided by this zero-key lookup."
        ),
    ),
    ProviderSpec(
        id="tls_ct_crtsh",
        display_name="Certificate Transparency (crt.sh)",
        supported_ioc_types=("domain", "url", "email"),
        opsec_mode="Passive CT log JSON query (never contacts target server/C2)",
        ttl_hours=DEFAULT_TTL_HOURS,
        zero_key=True,
        endpoint_hint="https://crt.sh/?q=...&output=json",
        limitations=(
            "Certificate Transparency logs may lag, rate-limit, or omit non-CT certs. "
            "Valid TLS certificates do not imply benignity."
        ),
    ),
)

PROVIDER_BY_ID: dict[str, ProviderSpec] = {spec.id: spec for spec in PROVIDER_CATALOG}


@dataclass(frozen=True)
class ProviderResult:
    provider: str
    lookup_target: str
    status: str  # ok|no_data|unsupported|timeout|rate_limited|error|ssrf_blocked
    summary: str | None = None
    normalized_data: dict[str, object] = field(default_factory=dict)
    limitations: str | None = None
    epistemic_label: str = "source_claim"
    http_status: int | None = None
    duration_ms: int = 0


class EnrichmentFetchError(RuntimeError):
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


def _elapsed_ms(start: float) -> int:
    return max(0, int((time.monotonic() - start) * 1000))


def _parse_ip_literal(raw: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(raw.strip().strip("[]"))
    except ValueError:
        return None


def _extract_lookup_target(ioc_type: str, normalized_value: str) -> tuple[str, str, bool, str]:
    """Return (target_kind, target_value, is_domain_only_extract, note).

    target_kind is one of: 'ip', 'domain', 'hash'.
    """
    if ioc_type in ("ipv4", "ipv6"):
        return "ip", normalized_value.strip(), False, ""
    if ioc_type in ("md5", "sha1", "sha256"):
        return "hash", normalized_value.strip(), False, ""
    if ioc_type == "domain":
        return "domain", normalized_value.strip().lower().rstrip("."), False, ""
    if ioc_type == "url":
        parsed = urlsplit(normalized_value.strip())
        host = (parsed.hostname or "").strip().lower().rstrip(".")
        if _parse_ip_literal(host) is not None:
            return "ip", host, True, "Extracted IP host from URL indicator."
        return "domain", host, True, "Domain-only lookup extracted from URL indicator."
    if ioc_type == "email":
        parts = normalized_value.strip().rsplit("@", 1)
        domain = parts[1].lower().rstrip(".") if len(parts) == 2 else ""
        return "domain", domain, True, "Domain-only lookup extracted from email indicator."
    return "hash", normalized_value.strip(), False, ""


def _fetch_json_safely(
    url: str,
    *,
    transport: httpx.BaseTransport | None = None,
    resolver: ResolverFn = default_dns_resolver,
    timeout_seconds: float = TIMEOUT_SECONDS,
    max_bytes: int = MAX_RESPONSE_BYTES,
    max_redirects: int = MAX_REDIRECTS,
) -> tuple[int, Any]:
    parsed = urlsplit(url)
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if parsed.scheme.lower() != "https" or host not in ALLOWLISTED_INITIAL_HOSTS:
        raise EnrichmentFetchError(
            "Initial enrichment endpoint is not in the free zero-key allowlist.",
            status_kind="ssrf_blocked",
        )

    try:
        validated = validate_outbound_url(url, resolver=resolver, resolve_dns=True)
    except SSRFBlockedError as exc:
        raise EnrichmentFetchError(
            f"SSRF blocked: {exc}",
            status_kind="ssrf_blocked",
        ) from None

    current_url = validated.url
    headers = {
        "User-Agent": USER_AGENT,
        "Accept": "application/dns-json, application/rdap+json, application/json",
    }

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
                            raise EnrichmentFetchError(
                                f"Redirect SSRF blocked: {exc}",
                                status_kind="ssrf_blocked",
                                http_status=resp.status_code,
                            ) from None
                        current_url = next_target.url
                        continue

                    if resp.status_code == 429:
                        raise EnrichmentFetchError(
                            "Provider rate limited request (HTTP 429).",
                            status_kind="rate_limited",
                            http_status=429,
                        )
                    if resp.status_code == 404:
                        raise EnrichmentFetchError(
                            "Provider returned no matching record (HTTP 404).",
                            status_kind="no_data",
                            http_status=404,
                        )
                    if resp.status_code >= 400:
                        raise EnrichmentFetchError(
                            f"Provider returned HTTP {resp.status_code}.",
                            status_kind="error",
                            http_status=resp.status_code,
                        )

                    chunks: list[bytes] = []
                    total = 0
                    for chunk in resp.iter_bytes():
                        total += len(chunk)
                        if total > max_bytes:
                            raise EnrichmentFetchError(
                                f"Provider response exceeded {max_bytes} byte limit.",
                                status_kind="error",
                                http_status=resp.status_code,
                            )
                        chunks.append(chunk)

                    raw_text = b"".join(chunks).decode("utf-8", errors="replace").strip()
                    if not raw_text:
                        raise EnrichmentFetchError(
                            "Provider returned empty response body.",
                            status_kind="no_data",
                            http_status=resp.status_code,
                        )
                    try:
                        return resp.status_code, json.loads(raw_text)
                    except json.JSONDecodeError:
                        raise EnrichmentFetchError(
                            "Provider returned malformed JSON.",
                            status_kind="error",
                            http_status=resp.status_code,
                        ) from None
    except EnrichmentFetchError:
        raise
    except httpx.TimeoutException:
        raise EnrichmentFetchError("Provider request timed out.", status_kind="timeout") from None
    except httpx.HTTPError as exc:
        raise EnrichmentFetchError(
            f"HTTP transport error: {type(exc).__name__}",
            status_kind="error",
        ) from None

    raise EnrichmentFetchError("Redirect limit exceeded.", status_kind="ssrf_blocked")


def _extract_doh_answers(payload: Any, *, strip_quotes: bool = False) -> list[str]:
    if not isinstance(payload, dict):
        return []
    answers = payload.get("Answer")
    if not isinstance(answers, list):
        return []
    out: list[str] = []
    seen: set[str] = set()
    for item in answers:
        if not isinstance(item, dict):
            continue
        raw = item.get("data")
        if not isinstance(raw, str):
            continue
        cleaned = raw.strip()
        if strip_quotes:
            cleaned = cleaned.replace('"', "").strip()
        cleaned = cleaned.rstrip(".")
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            out.append(cleaned)
    return out


def _run_dns_doh(
    target: str,
    note: str,
    *,
    transport: httpx.BaseTransport | None,
    resolver: ResolverFn,
) -> ProviderResult:
    start = time.monotonic()
    records: dict[str, list[str]] = {}
    last_http: int | None = None
    saw_ok = False
    for rtype in ("A", "AAAA", "MX", "NS", "TXT"):
        url = f"https://dns.google/resolve?name={quote(target)}&type={rtype}"
        try:
            http_status, payload = _fetch_json_safely(url, transport=transport, resolver=resolver)
            last_http = http_status
            saw_ok = True
            vals = _extract_doh_answers(payload, strip_quotes=(rtype == "TXT"))
            if vals:
                records[rtype] = vals[:20]
        except EnrichmentFetchError as exc:
            if exc.status_kind in ("rate_limited", "timeout", "ssrf_blocked", "error") and not (
                saw_ok
            ):
                return ProviderResult(
                    provider="dns_doh",
                    lookup_target=target,
                    status=exc.status_kind,
                    summary=str(exc),
                    limitations=note or PROVIDER_BY_ID["dns_doh"].limitations,
                    http_status=exc.http_status,
                    duration_ms=_elapsed_ms(start),
                )
            if exc.status_kind in ("rate_limited", "ssrf_blocked"):
                return ProviderResult(
                    provider="dns_doh",
                    lookup_target=target,
                    status=exc.status_kind,
                    summary=str(exc),
                    normalized_data={"records": records} if records else {},
                    limitations=note or PROVIDER_BY_ID["dns_doh"].limitations,
                    http_status=exc.http_status,
                    duration_ms=_elapsed_ms(start),
                )

    limitations = PROVIDER_BY_ID["dns_doh"].limitations
    if note:
        limitations = f"{note} {limitations}"
    total_vals = sum(len(v) for v in records.values())
    if not records:
        return ProviderResult(
            provider="dns_doh",
            lookup_target=target,
            status="no_data",
            summary=f"No DNS records returned for {target}.",
            normalized_data={"records": {}},
            limitations=limitations,
            http_status=last_http,
            duration_ms=_elapsed_ms(start),
        )
    return ProviderResult(
        provider="dns_doh",
        lookup_target=target,
        status="ok",
        summary=f"Resolved {total_vals} DNS record(s) across {', '.join(sorted(records.keys()))}.",
        normalized_data={"records": records},
        limitations=limitations,
        http_status=last_http,
        duration_ms=_elapsed_ms(start),
    )


def _run_reverse_dns(
    addr: ipaddress.IPv4Address | ipaddress.IPv6Address,
    *,
    transport: httpx.BaseTransport | None,
    resolver: ResolverFn,
) -> ProviderResult:
    start = time.monotonic()
    ptr_name = addr.reverse_pointer
    url = f"https://dns.google/resolve?name={quote(ptr_name)}&type=PTR"
    limitations = PROVIDER_BY_ID["reverse_dns"].limitations
    try:
        http_status, payload = _fetch_json_safely(url, transport=transport, resolver=resolver)
    except EnrichmentFetchError as exc:
        return ProviderResult(
            provider="reverse_dns",
            lookup_target=str(addr),
            status=exc.status_kind,
            summary=str(exc),
            limitations=limitations,
            http_status=exc.http_status,
            duration_ms=_elapsed_ms(start),
        )

    ptrs = _extract_doh_answers(payload)
    if not ptrs:
        return ProviderResult(
            provider="reverse_dns",
            lookup_target=str(addr),
            status="no_data",
            summary=f"No PTR record found for {addr}.",
            normalized_data={"ptr_name": ptr_name, "hostnames": []},
            limitations=limitations,
            http_status=http_status,
            duration_ms=_elapsed_ms(start),
        )
    return ProviderResult(
        provider="reverse_dns",
        lookup_target=str(addr),
        status="ok",
        summary=f"Found {len(ptrs)} PTR record(s): {', '.join(ptrs[:3])}.",
        normalized_data={"ptr_name": ptr_name, "hostnames": ptrs[:20]},
        limitations=limitations,
        http_status=http_status,
        duration_ms=_elapsed_ms(start),
    )


def _extract_vcard_fn(entity: dict[str, Any]) -> str | None:
    vcard = entity.get("vcardArray")
    if not isinstance(vcard, list) or len(vcard) < 2 or not isinstance(vcard[1], list):
        return None
    for row in vcard[1]:
        if isinstance(row, list) and len(row) >= 4 and row[0] == "fn":
            val = row[3]
            if isinstance(val, str) and val.strip():
                return val.strip()
    return None


def _parse_rdap_payload(payload: Any) -> dict[str, object]:
    if not isinstance(payload, dict):
        return {}
    out: dict[str, object] = {}
    for key in ("handle", "name", "ldhName", "country", "ipVersion"):
        val = payload.get(key)
        if isinstance(val, str) and val.strip():
            out[key] = val.strip()

    statuses = payload.get("status")
    if isinstance(statuses, list):
        out["status"] = [str(s).strip() for s in statuses if str(s).strip()][:15]

    cidrs = payload.get("cidr0_cidrs")
    parsed_cidrs: list[str] = []
    if isinstance(cidrs, list):
        for entry in cidrs:
            if isinstance(entry, dict):
                prefix = entry.get("v4prefix") or entry.get("v6prefix")
                length = entry.get("length")
                if prefix is not None and length is not None:
                    parsed_cidrs.append(f"{prefix}/{length}")
    if parsed_cidrs:
        out["cidr"] = parsed_cidrs[:10]
    elif payload.get("startAddress") and payload.get("endAddress"):
        out["ip_range"] = f"{payload['startAddress']} - {payload['endAddress']}"

    entities = payload.get("entities")
    if isinstance(entities, list):
        for ent in entities:
            if not isinstance(ent, dict):
                continue
            roles = ent.get("roles") if isinstance(ent.get("roles"), list) else []
            if any(r in roles for r in ("registrar", "registrant", "administrative", "technical")):
                fn = _extract_vcard_fn(ent)
                if fn:
                    out["org_or_registrar"] = fn
                    break

    events = payload.get("events")
    if isinstance(events, list):
        for ev in events:
            if not isinstance(ev, dict):
                continue
            action = str(ev.get("eventAction") or "").strip().lower()
            date_val = ev.get("eventDate")
            if not isinstance(date_val, str) or not date_val.strip():
                continue
            if action == "registration":
                out["registration_date"] = date_val.strip()
            elif action == "expiration":
                out["expiration_date"] = date_val.strip()
            elif action == "last changed":
                out["last_changed_date"] = date_val.strip()

    return out


def _run_rdap(
    target_kind: str,
    target: str,
    note: str,
    *,
    transport: httpx.BaseTransport | None,
    resolver: ResolverFn,
) -> ProviderResult:
    start = time.monotonic()
    path = "ip" if target_kind == "ip" else "domain"
    url = f"https://rdap.org/{path}/{quote(target, safe=':')}"
    limitations = PROVIDER_BY_ID["rdap"].limitations
    if note:
        limitations = f"{note} {limitations}"
    try:
        http_status, payload = _fetch_json_safely(url, transport=transport, resolver=resolver)
    except EnrichmentFetchError as exc:
        return ProviderResult(
            provider="rdap",
            lookup_target=target,
            status=exc.status_kind,
            summary=str(exc),
            limitations=limitations,
            http_status=exc.http_status,
            duration_ms=_elapsed_ms(start),
        )

    parsed = _parse_rdap_payload(payload)
    if not parsed:
        return ProviderResult(
            provider="rdap",
            lookup_target=target,
            status="no_data",
            summary=f"RDAP returned empty registration metadata for {target}.",
            normalized_data={},
            limitations=limitations,
            http_status=http_status,
            duration_ms=_elapsed_ms(start),
        )
    parts: list[str] = []
    if parsed.get("org_or_registrar"):
        parts.append(str(parsed["org_or_registrar"]))
    if parsed.get("country"):
        parts.append(f"country={parsed['country']}")
    if parsed.get("handle"):
        parts.append(f"handle={parsed['handle']}")
    summary = " · ".join(parts) if parts else f"RDAP metadata retrieved for {target}."
    return ProviderResult(
        provider="rdap",
        lookup_target=target,
        status="ok",
        summary=summary,
        normalized_data=parsed,
        limitations=limitations,
        http_status=http_status,
        duration_ms=_elapsed_ms(start),
    )


def _cymru_query_name(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str:
    if isinstance(addr, ipaddress.IPv4Address):
        reversed_octets = ".".join(reversed(str(addr).split(".")))
        return f"{reversed_octets}.origin.asn.cymru.com"
    hex_digits = addr.exploded.replace(":", "")
    reversed_nibbles = ".".join(reversed(hex_digits))
    return f"{reversed_nibbles}.origin6.asn.cymru.com"


def _run_asn_geo_cymru(
    addr: ipaddress.IPv4Address | ipaddress.IPv6Address,
    *,
    transport: httpx.BaseTransport | None,
    resolver: ResolverFn,
) -> ProviderResult:
    start = time.monotonic()
    limitations = PROVIDER_BY_ID["asn_geo_cymru"].limitations
    qname = _cymru_query_name(addr)
    origin_url = f"https://dns.google/resolve?name={quote(qname)}&type=TXT"
    try:
        http_status, payload = _fetch_json_safely(
            origin_url, transport=transport, resolver=resolver
        )
    except EnrichmentFetchError as exc:
        return ProviderResult(
            provider="asn_geo_cymru",
            lookup_target=str(addr),
            status=exc.status_kind,
            summary=str(exc),
            limitations=limitations,
            http_status=exc.http_status,
            duration_ms=_elapsed_ms(start),
        )

    txt_rows = _extract_doh_answers(payload, strip_quotes=True)
    if not txt_rows:
        return ProviderResult(
            provider="asn_geo_cymru",
            lookup_target=str(addr),
            status="no_data",
            summary=f"No BGP/ASN origin record found for {addr}.",
            normalized_data={},
            limitations=limitations,
            http_status=http_status,
            duration_ms=_elapsed_ms(start),
        )

    fields = [part.strip() for part in txt_rows[0].split("|")]
    asn_raw = fields[0].split()[0] if fields and fields[0] else ""
    bgp_prefix = fields[1] if len(fields) > 1 else None
    country_code = fields[2] if len(fields) > 2 else None
    rir = fields[3] if len(fields) > 3 else None
    allocated_date = fields[4] if len(fields) > 4 else None
    as_name: str | None = None

    if asn_raw.isdigit():
        asn_url = f"https://dns.google/resolve?name={quote(f'AS{asn_raw}.asn.cymru.com')}&type=TXT"
        try:
            _, asn_payload = _fetch_json_safely(asn_url, transport=transport, resolver=resolver)
            asn_rows = _extract_doh_answers(asn_payload, strip_quotes=True)
            if asn_rows:
                asn_fields = [part.strip() for part in asn_rows[0].split("|")]
                if len(asn_fields) >= 5 and asn_fields[4]:
                    as_name = asn_fields[4]
        except EnrichmentFetchError:
            as_name = None

    normalized: dict[str, object] = {
        "asn": f"AS{asn_raw}" if asn_raw.isdigit() else asn_raw or None,
        "as_name": as_name,
        "bgp_prefix": bgp_prefix,
        "country_code": country_code,
        "rir": rir,
        "allocated_date": allocated_date,
    }
    label = f"AS{asn_raw}" if asn_raw.isdigit() else asn_raw
    summary_parts = [p for p in (label, as_name, country_code, bgp_prefix) if p]
    return ProviderResult(
        provider="asn_geo_cymru",
        lookup_target=str(addr),
        status="ok",
        summary=" · ".join(summary_parts) if summary_parts else f"ASN data found for {addr}.",
        normalized_data=normalized,
        limitations=limitations,
        http_status=http_status,
        duration_ms=_elapsed_ms(start),
    )


def _run_tls_ct_crtsh(
    target: str,
    note: str,
    *,
    transport: httpx.BaseTransport | None,
    resolver: ResolverFn,
) -> ProviderResult:
    start = time.monotonic()
    limitations = PROVIDER_BY_ID["tls_ct_crtsh"].limitations
    if note:
        limitations = f"{note} {limitations}"
    url = f"https://crt.sh/?q={quote(target)}&output=json"
    try:
        http_status, payload = _fetch_json_safely(url, transport=transport, resolver=resolver)
    except EnrichmentFetchError as exc:
        return ProviderResult(
            provider="tls_ct_crtsh",
            lookup_target=target,
            status=exc.status_kind,
            summary=str(exc),
            limitations=limitations,
            http_status=exc.http_status,
            duration_ms=_elapsed_ms(start),
        )

    if not isinstance(payload, list) or not payload:
        return ProviderResult(
            provider="tls_ct_crtsh",
            lookup_target=target,
            status="no_data",
            summary=f"No Certificate Transparency entries found for {target}.",
            normalized_data={"cert_count": 0, "issuers": [], "common_names": [], "sans": []},
            limitations=limitations,
            http_status=http_status,
            duration_ms=_elapsed_ms(start),
        )

    issuers: list[str] = []
    common_names: list[str] = []
    sans: list[str] = []
    not_befores: list[str] = []
    not_afters: list[str] = []

    for cert in payload[:50]:
        if not isinstance(cert, dict):
            continue
        issuer = str(cert.get("issuer_name") or "").strip()
        if issuer and issuer not in issuers and len(issuers) < 15:
            issuers.append(issuer)
        cn = str(cert.get("common_name") or "").strip().lower()
        if cn and cn not in common_names and len(common_names) < 20:
            common_names.append(cn)
        nv = str(cert.get("name_value") or "").strip()
        for line in nv.splitlines():
            san = line.strip().lower()
            if san and san not in sans and len(sans) < 30:
                sans.append(san)
        nb = str(cert.get("not_before") or "").strip()
        if nb:
            not_befores.append(nb)
        na = str(cert.get("not_after") or "").strip()
        if na:
            not_afters.append(na)

    normalized: dict[str, object] = {
        "cert_count": len(payload),
        "issuers": issuers,
        "common_names": common_names,
        "sans": sans,
        "earliest_not_before": min(not_befores) if not_befores else None,
        "latest_not_after": max(not_afters) if not_afters else None,
    }
    return ProviderResult(
        provider="tls_ct_crtsh",
        lookup_target=target,
        status="ok",
        summary=(
            f"Found {len(payload)} CT log entry/entries ({len(issuers)} issuer(s), "
            f"{len(sans)} SAN(s))."
        ),
        normalized_data=normalized,
        limitations=limitations,
        http_status=http_status,
        duration_ms=_elapsed_ms(start),
    )


def default_providers_for_ioc(ioc_type: str) -> list[str]:
    return [spec.id for spec in PROVIDER_CATALOG if ioc_type in spec.supported_ioc_types]


def run_provider_for_ioc(
    provider_id: str,
    *,
    ioc_type: str,
    normalized_value: str,
    transport: httpx.BaseTransport | None = None,
    resolver: ResolverFn = default_dns_resolver,
) -> ProviderResult:
    target_kind, target_value, _is_extract, note = _extract_lookup_target(
        ioc_type, normalized_value
    )
    spec = PROVIDER_BY_ID[provider_id]

    if target_kind == "hash":
        return ProviderResult(
            provider=provider_id,
            lookup_target=target_value,
            status="unsupported",
            summary="Hash enrichment skipped (no zero-key free provider configured).",
            limitations=HASH_UNSUPPORTED_LIMITATION,
        )

    if target_kind == "ip":
        addr = _parse_ip_literal(target_value)
        if addr is None:
            return ProviderResult(
                provider=provider_id,
                lookup_target=target_value,
                status="error",
                summary="Could not parse IP target for enrichment.",
                limitations=spec.limitations,
            )
        if is_blocked_ip(addr):
            return ProviderResult(
                provider=provider_id,
                lookup_target=str(addr),
                status="unsupported",
                summary="Enrichment skipped for non-routable internal IP address.",
                limitations=NON_ROUTABLE_LIMITATION,
            )
        if provider_id == "reverse_dns":
            return _run_reverse_dns(addr, transport=transport, resolver=resolver)
        if provider_id == "rdap":
            return _run_rdap("ip", str(addr), note, transport=transport, resolver=resolver)
        if provider_id == "asn_geo_cymru":
            return _run_asn_geo_cymru(addr, transport=transport, resolver=resolver)
        return ProviderResult(
            provider=provider_id,
            lookup_target=str(addr),
            status="unsupported",
            summary=f"Provider '{provider_id}' does not support IP-address targets.",
            limitations=spec.limitations,
        )

    # domain target (from domain, url host, or email domain)
    if not target_value:
        return ProviderResult(
            provider=provider_id,
            lookup_target=normalized_value,
            status="unsupported",
            summary="Could not extract a domain host for enrichment.",
            limitations=spec.limitations,
        )
    if target_value in ("localhost", "ip6-localhost") or target_value.endswith(
        (".localhost", ".local", ".internal", ".home.arpa")
    ):
        return ProviderResult(
            provider=provider_id,
            lookup_target=target_value,
            status="unsupported",
            summary="Enrichment skipped for internal/local hostname.",
            limitations=NON_ROUTABLE_LIMITATION,
        )

    if provider_id == "dns_doh":
        return _run_dns_doh(target_value, note, transport=transport, resolver=resolver)
    if provider_id == "rdap":
        return _run_rdap("domain", target_value, note, transport=transport, resolver=resolver)
    if provider_id == "tls_ct_crtsh":
        return _run_tls_ct_crtsh(target_value, note, transport=transport, resolver=resolver)
    return ProviderResult(
        provider=provider_id,
        lookup_target=target_value,
        status="unsupported",
        summary=f"Provider '{provider_id}' only supports public routable IPv4/IPv6 indicators.",
        limitations=spec.limitations,
    )


class M22ZeroKeyAdapter(BaseProviderAdapter):
    """BaseProviderAdapter wrapper for existing M22 zero-key passive providers."""

    allowlisted_hosts = ALLOWLISTED_INITIAL_HOSTS

    def __init__(self, spec: ProviderSpec) -> None:
        self.adapter_key = spec.id
        self.display_name = spec.display_name

    def lookup(
        self,
        target: str,
        *,
        transport: httpx.BaseTransport | None = None,
        resolver: ResolverFn = default_dns_resolver,
        timeout_seconds: float = TIMEOUT_SECONDS,
        max_retries: int = 1,
    ) -> AdapterResult:
        ioc_type = (
            "ipv6"
            if ":" in target and "@" not in target and "://" not in target
            else ("ipv4" if _parse_ip_literal(target) is not None else "domain")
        )
        res = run_provider_for_ioc(
            self.adapter_key,
            ioc_type=ioc_type,
            normalized_value=target,
            transport=transport,
            resolver=resolver,
        )
        return AdapterResult(
            adapter_key=res.provider,
            lookup_target=res.lookup_target,
            status=res.status,
            summary=res.summary,
            normalized_data=dict(res.normalized_data),
            limitations=res.limitations,
            epistemic_label=res.epistemic_label,
            http_status=res.http_status,
            duration_ms=res.duration_ms,
        )


ADAPTER_INSTANCES: dict[str, BaseProviderAdapter] = {
    spec.id: M22ZeroKeyAdapter(spec) for spec in PROVIDER_CATALOG
}
