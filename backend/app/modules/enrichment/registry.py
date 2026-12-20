from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import EnrichmentProviderConfig
from app.modules.enrichment.adapter_base import is_secret_configured


@dataclass(frozen=True)
class StarterProviderSpec:
    adapter_key: str
    display_name: str
    category: str
    official_endpoint: str
    capabilities: tuple[str, ...]
    supported_types: tuple[str, ...]
    auth_mode: str
    secret_env_var_name: str | None
    is_enabled_default: bool
    quota_per_minute: int | None
    quota_per_day: int | None
    attribution_notice: str
    terms_url: str
    privacy_classification: str
    opsec_notes: str
    limitations: str
    group: str  # zero_key_active | free_key_community | optional_stub


STARTER_PROVIDER_SPECS: tuple[StarterProviderSpec, ...] = (
    # --- Enabled by default: Verified zero-key free providers ---
    StarterProviderSpec(
        adapter_key="dns_doh",
        display_name="DNS-over-HTTPS (dns.google)",
        category="enrichment",
        official_endpoint="https://dns.google/resolve",
        capabilities=("dns_records", "passive_lookup"),
        supported_types=("domain", "url", "email"),
        auth_mode="none",
        secret_env_var_name=None,
        is_enabled_default=True,
        quota_per_minute=30,
        quota_per_day=1000,
        attribution_notice="Google Public DNS-over-HTTPS JSON API.",
        terms_url="https://developers.google.com/speed/public-dns/docs/doh/json",
        privacy_classification="public_lookup",
        opsec_notes="Domain-only lookup for URL/email; never contacts target server.",
        limitations="Public resolver snapshot only; missing records do not imply benignity.",
        group="zero_key_active",
    ),
    StarterProviderSpec(
        adapter_key="reverse_dns",
        display_name="Reverse DNS PTR (DoH)",
        category="enrichment",
        official_endpoint="https://dns.google/resolve",
        capabilities=("ptr_lookup", "passive_lookup"),
        supported_types=("ipv4", "ipv6"),
        auth_mode="none",
        secret_env_var_name=None,
        is_enabled_default=True,
        quota_per_minute=30,
        quota_per_day=1000,
        attribution_notice="Google Public DNS-over-HTTPS PTR resolution.",
        terms_url="https://developers.google.com/speed/public-dns/docs/doh/json",
        privacy_classification="public_lookup",
        opsec_notes="Public routable IPs only; RFC1918/loopback never leave THREATNEX.",
        limitations="Many legitimate and malicious hosts omit PTR records.",
        group="zero_key_active",
    ),
    StarterProviderSpec(
        adapter_key="rdap",
        display_name="RDAP Registration (rdap.org)",
        category="enrichment",
        official_endpoint="https://rdap.org/",
        capabilities=("registration_metadata", "whois_replacement"),
        supported_types=("ipv4", "ipv6", "domain", "url", "email"),
        auth_mode="none",
        secret_env_var_name=None,
        is_enabled_default=True,
        quota_per_minute=15,
        quota_per_day=500,
        attribution_notice="RFC 9083 RDAP bootstrap via rdap.org.",
        terms_url="https://about.rdap.org/",
        privacy_classification="public_lookup",
        opsec_notes="Redirects strictly SSRF-validated (max 2 hops).",
        limitations="Registrant fields may be privacy-redacted depending on TLD/RIR.",
        group="zero_key_active",
    ),
    StarterProviderSpec(
        adapter_key="asn_geo_cymru",
        display_name="Team Cymru BGP/ASN (DoH TXT)",
        category="enrichment",
        official_endpoint="https://dns.google/resolve",
        capabilities=("asn_lookup", "bgp_prefix", "rir_country"),
        supported_types=("ipv4", "ipv6"),
        auth_mode="none",
        secret_env_var_name=None,
        is_enabled_default=True,
        quota_per_minute=20,
        quota_per_day=500,
        attribution_notice="Team Cymru IP-to-ASN DNS mapping (via DoH TXT).",
        terms_url="https://www.team-cymru.com/ip-asn-mapping",
        privacy_classification="public_lookup",
        opsec_notes="Public routable IPs only.",
        limitations="Country/RIR scope only; no city-level GeoIP or hosting reputation.",
        group="zero_key_active",
    ),
    StarterProviderSpec(
        adapter_key="tls_ct_crtsh",
        display_name="Certificate Transparency (crt.sh)",
        category="enrichment",
        official_endpoint="https://crt.sh/",
        capabilities=("ct_logs", "san_discovery"),
        supported_types=("domain", "url", "email"),
        auth_mode="none",
        secret_env_var_name=None,
        is_enabled_default=True,
        quota_per_minute=10,
        quota_per_day=200,
        attribution_notice="Sectigo Certificate Transparency search (crt.sh).",
        terms_url="https://crt.sh/",
        privacy_classification="public_lookup",
        opsec_notes="Passive CT log query; never initiates TLS handshake with target.",
        limitations="CT logs may lag or rate-limit; valid certs do not prove benignity.",
        group="zero_key_active",
    ),
    StarterProviderSpec(
        adapter_key="first_epss",
        display_name="FIRST EPSS Probability API",
        category="vulnerability",
        official_endpoint="https://api.first.org/data/v1/epss",
        capabilities=("epss_score", "exploit_probability"),
        supported_types=("cve",),
        auth_mode="none",
        secret_env_var_name=None,
        is_enabled_default=True,
        quota_per_minute=30,
        quota_per_day=1000,
        attribution_notice="FIRST Exploit Prediction Scoring System (EPSS).",
        terms_url="https://www.first.org/epss/api",
        privacy_classification="public_lookup",
        opsec_notes="Queries public CVE identifier only; zero internal asset data sent.",
        limitations="Statistical 30-day probability estimate; low EPSS does not prove safety.",
        group="zero_key_active",
    ),
    StarterProviderSpec(
        adapter_key="cisa_kev",
        display_name="CISA Known Exploited Vulnerabilities",
        category="vulnerability",
        official_endpoint=(
            "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
        ),
        capabilities=("kev_catalog", "exploitation_confirmation"),
        supported_types=("cve",),
        auth_mode="none",
        secret_env_var_name=None,
        is_enabled_default=True,
        quota_per_minute=6,
        quota_per_day=100,
        attribution_notice="CISA KEV Catalog (CC0 1.0 Public Domain).",
        terms_url="https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
        privacy_classification="public_lookup",
        opsec_notes="Downloads public JSON catalog; zero org data transmitted.",
        limitations="Absence from KEV does NOT mean a CVE is unexploited or safe.",
        group="zero_key_active",
    ),
    # --- Disabled by default: Free-key community (2026 abuse.ch Auth-Key & NVD 2.0) ---
    StarterProviderSpec(
        adapter_key="abusech_threatfox",
        display_name="abuse.ch ThreatFox",
        category="reputation",
        official_endpoint="https://threatfox-api.abuse.ch/api/v1/",
        capabilities=("ioc_reputation", "malware_attribution"),
        supported_types=("ipv4", "domain", "url", "md5", "sha256"),
        auth_mode="api_key_env",
        secret_env_var_name="ABUSECH_AUTH_KEY",
        is_enabled_default=False,
        quota_per_minute=20,
        quota_per_day=1000,
        attribution_notice="abuse.ch ThreatFox (Terms of Use & Fair Use Principles; not CC0).",
        terms_url="https://threatfox.abuse.ch/api/",
        privacy_classification="public_lookup",
        opsec_notes="Requires free-account Auth-Key in server env var ABUSECH_AUTH_KEY.",
        limitations="Community-contributed IOCs; verify provenance before blocking.",
        group="free_key_community",
    ),
    StarterProviderSpec(
        adapter_key="abusech_urlhaus",
        display_name="abuse.ch URLhaus",
        category="reputation",
        official_endpoint="https://urlhaus-api.abuse.ch",
        capabilities=("url_reputation", "payload_tracking"),
        supported_types=("url", "domain", "ipv4", "md5", "sha256"),
        auth_mode="api_key_env",
        secret_env_var_name="ABUSECH_AUTH_KEY",
        is_enabled_default=False,
        quota_per_minute=20,
        quota_per_day=1000,
        attribution_notice="abuse.ch URLhaus (Terms of Use & Fair Use Principles; not CC0).",
        terms_url="https://urlhaus-api.abuse.ch/",
        privacy_classification="public_lookup",
        opsec_notes="Requires free-account Auth-Key in server env var ABUSECH_AUTH_KEY.",
        limitations="Tracks malware distribution URLs; clean status does not prove benignity.",
        group="free_key_community",
    ),
    StarterProviderSpec(
        adapter_key="abusech_malwarebazaar",
        display_name="abuse.ch MalwareBazaar",
        category="sandbox",
        official_endpoint="https://mb-api.abuse.ch/api/v1/",
        capabilities=("hash_lookup", "sample_metadata"),
        supported_types=("md5", "sha1", "sha256"),
        auth_mode="api_key_env",
        secret_env_var_name="ABUSECH_AUTH_KEY",
        is_enabled_default=False,
        quota_per_minute=20,
        quota_per_day=1000,
        attribution_notice="abuse.ch MalwareBazaar (Terms of Use & Fair Use; not CC0).",
        terms_url="https://bazaar.abuse.ch/api/",
        privacy_classification="public_lookup",
        opsec_notes="Requires free-account Auth-Key in server env var ABUSECH_AUTH_KEY.",
        limitations="File hash lookups only; never uploads private files automatically.",
        group="free_key_community",
    ),
    StarterProviderSpec(
        adapter_key="nist_nvd_v2",
        display_name="NIST NVD CVE API v2.0",
        category="vulnerability",
        official_endpoint="https://services.nvd.nist.gov/rest/json/cves/2.0",
        capabilities=("cve_details", "cvss_scoring", "cwe_mapping"),
        supported_types=("cve",),
        auth_mode="api_key_env",
        secret_env_var_name="NVD_API_KEY",
        is_enabled_default=False,
        quota_per_minute=10,
        quota_per_day=500,
        attribution_notice="Uses NVD API (not endorsed or certified by NVD).",
        terms_url="https://nvd.nist.gov/developers/terms-of-use",
        privacy_classification="public_lookup",
        opsec_notes="5 req/30s keyless vs 50 req/30s with optional NVD_API_KEY env var.",
        limitations="Rate-limited upstream; CVSS updates may lag vendor advisories.",
        group="free_key_community",
    ),
    # --- Disabled by default: Inactive upstream / optional commercial stubs ---
    StarterProviderSpec(
        adapter_key="abusech_feodo_tracker",
        display_name="abuse.ch Feodo Tracker (Inactive Upstream)",
        category="threat_feed",
        official_endpoint="https://feodotracker.abuse.ch/blocklist/",
        capabilities=("botnet_c2_blocklist",),
        supported_types=("ipv4",),
        auth_mode="none",
        secret_env_var_name=None,
        is_enabled_default=False,
        quota_per_minute=4,
        quota_per_day=24,
        attribution_notice="abuse.ch Feodo Tracker (not CC0).",
        terms_url="https://feodotracker.abuse.ch/blocklist/",
        privacy_classification="public_lookup",
        opsec_notes="Disabled: official blocklist page currently reports empty datasets.",
        limitations="Upstream currently reports empty datasets; do not rely on active coverage.",
        group="optional_stub",
    ),
    StarterProviderSpec(
        adapter_key="virustotal",
        display_name="VirusTotal (Optional / Commercial)",
        category="reputation",
        official_endpoint="https://www.virustotal.com/api/v3/",
        capabilities=("multi_av_reputation", "hash_lookup", "url_scan"),
        supported_types=("ipv4", "domain", "url", "md5", "sha1", "sha256"),
        auth_mode="api_key_env",
        secret_env_var_name="VT_API_KEY",
        is_enabled_default=False,
        quota_per_minute=4,
        quota_per_day=500,
        attribution_notice="VirusTotal API v3 (subject to VT Terms of Service).",
        terms_url="https://docs.virustotal.com/reference/overview",
        privacy_classification="commercial_external",
        opsec_notes="Future adapter slot; requires server env VT_API_KEY.",
        limitations="Public tier shares submitted samples; confidential IOCs require confirmation.",
        group="optional_stub",
    ),
    StarterProviderSpec(
        adapter_key="abuseipdb",
        display_name="AbuseIPDB (Optional)",
        category="reputation",
        official_endpoint="https://api.abuseipdb.com/api/v2/",
        capabilities=("ip_reputation",),
        supported_types=("ipv4", "ipv6"),
        auth_mode="api_key_env",
        secret_env_var_name="ABUSEIPDB_API_KEY",
        is_enabled_default=False,
        quota_per_minute=10,
        quota_per_day=1000,
        attribution_notice="AbuseIPDB API v2.",
        terms_url="https://www.abuseipdb.com/legal",
        privacy_classification="commercial_external",
        opsec_notes="Future adapter slot; requires server env ABUSEIPDB_API_KEY.",
        limitations="Crowd-reported abuse scores may contain false positives.",
        group="optional_stub",
    ),
    StarterProviderSpec(
        adapter_key="shodan",
        display_name="Shodan (Optional / Commercial)",
        category="enrichment",
        official_endpoint="https://api.shodan.io/",
        capabilities=("port_exposure", "banner_metadata"),
        supported_types=("ipv4", "ipv6", "domain"),
        auth_mode="api_key_env",
        secret_env_var_name="SHODAN_API_KEY",
        is_enabled_default=False,
        quota_per_minute=10,
        quota_per_day=100,
        attribution_notice="Shodan API.",
        terms_url="https://account.shodan.io/billing",
        privacy_classification="commercial_external",
        opsec_notes="Future adapter slot; requires server env SHODAN_API_KEY.",
        limitations="Paid credits required for full scan history.",
        group="optional_stub",
    ),
    StarterProviderSpec(
        adapter_key="censys",
        display_name="Censys (Optional / Commercial)",
        category="enrichment",
        official_endpoint="https://search.censys.io/api/v2/",
        capabilities=("host_exposure", "tls_metadata"),
        supported_types=("ipv4", "ipv6", "domain"),
        auth_mode="bearer_env",
        secret_env_var_name="CENSYS_API_TOKEN",
        is_enabled_default=False,
        quota_per_minute=10,
        quota_per_day=100,
        attribution_notice="Censys Search API.",
        terms_url="https://censys.com/legal/terms-of-service/",
        privacy_classification="commercial_external",
        opsec_notes="Future adapter slot; requires server env CENSYS_API_TOKEN.",
        limitations="Quota-restricted commercial tier.",
        group="optional_stub",
    ),
    StarterProviderSpec(
        adapter_key="alienvault_otx",
        display_name="AlienVault OTX (Optional)",
        category="reputation",
        official_endpoint="https://otx.alienvault.com/api/v1/",
        capabilities=("pulse_context", "ioc_reputation"),
        supported_types=("ipv4", "ipv6", "domain", "url", "md5", "sha1", "sha256", "cve"),
        auth_mode="api_key_env",
        secret_env_var_name="OTX_API_KEY",
        is_enabled_default=False,
        quota_per_minute=20,
        quota_per_day=1000,
        attribution_notice="LevelBlue / AlienVault Open Threat Exchange.",
        terms_url="https://otx.alienvault.com/api",
        privacy_classification="public_lookup",
        opsec_notes="Future adapter slot; requires server env OTX_API_KEY.",
        limitations="Community pulses vary widely in verification quality.",
        group="optional_stub",
    ),
)

STARTER_BY_KEY: dict[str, StarterProviderSpec] = {s.adapter_key: s for s in STARTER_PROVIDER_SPECS}


def ensure_org_provider_catalog(db: Session, org_id: UUID) -> list[EnrichmentProviderConfig]:
    """Idempotently seed missing starter provider configs for an organization."""
    existing = list(
        db.execute(
            select(EnrichmentProviderConfig).where(
                EnrichmentProviderConfig.organization_id == org_id
            )
        )
        .scalars()
        .all()
    )
    by_key = {row.adapter_key: row for row in existing}
    created = 0
    for spec in STARTER_PROVIDER_SPECS:
        if spec.adapter_key in by_key:
            continue
        row = EnrichmentProviderConfig(
            organization_id=org_id,
            adapter_key=spec.adapter_key,
            display_name=spec.display_name,
            category=spec.category,
            official_endpoint=spec.official_endpoint,
            capabilities=list(spec.capabilities),
            supported_types=list(spec.supported_types),
            auth_mode=spec.auth_mode,
            secret_env_var_name=spec.secret_env_var_name,
            is_enabled=spec.is_enabled_default,
            timeout_seconds=8,
            max_retries=1,
            quota_per_minute=spec.quota_per_minute,
            quota_per_day=spec.quota_per_day,
            daily_requests_used=0,
            attribution_notice=spec.attribution_notice[:240],
            terms_url=spec.terms_url,
            privacy_classification=spec.privacy_classification,
            requires_analyst_confirmation_for_confidential=True,
            opsec_notes=spec.opsec_notes,
            limitations=spec.limitations,
            last_health_status="unknown" if spec.is_enabled_default else "disabled",
        )
        db.add(row)
        existing.append(row)
        created += 1
    if created:
        db.commit()
    existing.sort(key=lambda r: r.adapter_key)
    return existing


def check_daily_quota_available(
    cfg: EnrichmentProviderConfig | None, *, now: datetime | None = None
) -> bool:
    if cfg is None or cfg.quota_per_day is None:
        return True
    today = (now or datetime.now(UTC)).strftime("%Y-%m-%d")
    if cfg.quota_window_date != today:
        return True
    return int(cfg.daily_requests_used) < int(cfg.quota_per_day)


def record_provider_usage_and_health(
    cfg: EnrichmentProviderConfig | None,
    *,
    result_status: str,
    error_summary: str | None = None,
    now: datetime | None = None,
) -> None:
    if cfg is None:
        return
    ref = now or datetime.now(UTC)
    today = ref.strftime("%Y-%m-%d")
    if cfg.quota_window_date != today:
        cfg.quota_window_date = today
        cfg.daily_requests_used = 0
    cfg.daily_requests_used = int(cfg.daily_requests_used) + 1
    cfg.last_health_checked_at = ref
    if result_status in ("ok", "no_data", "unsupported"):
        cfg.last_health_status = "healthy"
        cfg.last_error_summary = None
    elif result_status in ("quota_exhausted", "rate_limited"):
        cfg.last_health_status = "rate_limited"
        cfg.last_error_summary = (error_summary or "Rate limit or quota reached.")[:240]
    elif result_status == "timeout":
        cfg.last_health_status = "degraded"
        cfg.last_error_summary = (error_summary or "Timeout.")[:240]
    else:
        cfg.last_health_status = "unavailable"
        cfg.last_error_summary = (error_summary or result_status)[:240]


def serialize_provider_config(cfg: EnrichmentProviderConfig) -> dict[str, object]:
    spec = STARTER_BY_KEY.get(cfg.adapter_key)
    today = datetime.now(UTC).strftime("%Y-%m-%d")
    used = int(cfg.daily_requests_used) if cfg.quota_window_date == today else 0
    remaining = max(0, int(cfg.quota_per_day) - used) if cfg.quota_per_day is not None else None
    sec_ok = is_secret_configured(cfg.auth_mode, cfg.secret_env_var_name)
    return {
        "adapter_key": cfg.adapter_key,
        "display_name": cfg.display_name,
        "category": cfg.category,
        "group": spec.group if spec else "optional_stub",
        "official_endpoint": cfg.official_endpoint,
        "capabilities": list(cfg.capabilities or []),
        "supported_types": list(cfg.supported_types or []),
        "auth_mode": cfg.auth_mode,
        "secret_env_var_name": cfg.secret_env_var_name,
        "secret_configured": sec_ok,
        "is_enabled": bool(cfg.is_enabled),
        "timeout_seconds": int(cfg.timeout_seconds),
        "max_retries": int(cfg.max_retries),
        "quota_per_minute": cfg.quota_per_minute,
        "quota_per_day": cfg.quota_per_day,
        "daily_requests_used": used,
        "quota_remaining": remaining,
        "attribution_notice": cfg.attribution_notice,
        "terms_url": cfg.terms_url,
        "privacy_classification": cfg.privacy_classification,
        "requires_analyst_confirmation_for_confidential": bool(
            cfg.requires_analyst_confirmation_for_confidential
        ),
        "opsec_notes": cfg.opsec_notes,
        "limitations": cfg.limitations,
        "last_health_status": cfg.last_health_status,
        "last_health_checked_at": (
            cfg.last_health_checked_at.isoformat() if cfg.last_health_checked_at else None
        ),
        "last_error_summary": cfg.last_error_summary,
    }


def build_health_summary(rows: list[EnrichmentProviderConfig]) -> dict[str, object]:
    enabled = [r for r in rows if r.is_enabled]
    healthy = sum(1 for r in enabled if r.last_health_status == "healthy")
    degraded = sum(
        1 for r in enabled if r.last_health_status in ("degraded", "rate_limited", "unavailable")
    )
    missing_key = sum(
        1
        for r in rows
        if r.auth_mode != "none" and not is_secret_configured(r.auth_mode, r.secret_env_var_name)
    )
    return {
        "total_providers": len(rows),
        "enabled_count": len(enabled),
        "healthy_count": healthy,
        "degraded_or_rate_limited": degraded,
        "disabled_count": len(rows) - len(enabled),
        "missing_key_count": missing_key,
        "providers": [
            {
                "adapter_key": r.adapter_key,
                "display_name": r.display_name,
                "is_enabled": bool(r.is_enabled),
                "last_health_status": r.last_health_status,
                "secret_configured": is_secret_configured(r.auth_mode, r.secret_env_var_name),
            }
            for r in rows
        ],
    }
