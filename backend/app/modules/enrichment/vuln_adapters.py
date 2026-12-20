from __future__ import annotations

import time
from datetime import UTC, datetime
from urllib.parse import quote
from uuid import UUID

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import EnrichmentProviderConfig, Vulnerability
from app.modules.enrichment.adapter_base import (
    CISA_KEV_MAX_BYTES,
    DEFAULT_MAX_RETRIES,
    DEFAULT_TIMEOUT_SECONDS,
    AdapterFetchError,
    AdapterResult,
    BaseProviderAdapter,
    fetch_json_guarded,
)
from app.modules.enrichment.registry import (
    check_daily_quota_available,
    ensure_org_provider_catalog,
    record_provider_usage_and_health,
)
from app.modules.security.ssrf import ResolverFn, default_dns_resolver
from app.modules.users.audit import record_audit_event


def _elapsed_ms(start: float) -> int:
    return max(0, int((time.monotonic() - start) * 1000))


def _parse_iso_dt(raw: object) -> datetime | None:
    if not isinstance(raw, str) or not raw.strip():
        return None
    s = raw.strip()
    try:
        if len(s) == 10:
            return datetime.strptime(s, "%Y-%m-%d").replace(tzinfo=UTC)
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        return dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)
    except ValueError:
        return None


class FirstEpssAdapter(BaseProviderAdapter):
    """Zero-key FIRST EPSS probability adapter (https://api.first.org/data/v1/epss)."""

    adapter_key = "first_epss"
    display_name = "FIRST EPSS Probability API"
    allowlisted_hosts = frozenset({"api.first.org"})

    def lookup(
        self,
        target: str,
        *,
        transport: httpx.BaseTransport | None = None,
        resolver: ResolverFn = default_dns_resolver,
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
        max_retries: int = DEFAULT_MAX_RETRIES,
    ) -> AdapterResult:
        start = time.monotonic()
        cve = target.strip().upper()
        url = f"https://api.first.org/data/v1/epss?cve={quote(cve)}"
        try:
            http_status, payload = fetch_json_guarded(
                url,
                allowlisted_hosts=self.allowlisted_hosts,
                transport=transport,
                resolver=resolver,
                timeout_seconds=timeout_seconds,
                max_retries=max_retries,
            )
        except AdapterFetchError as exc:
            return AdapterResult(
                adapter_key=self.adapter_key,
                lookup_target=cve,
                status=exc.status_kind,
                summary=str(exc),
                limitations="EPSS unavailable; never assume CVE is unexploitable or benign.",
                http_status=exc.http_status,
                duration_ms=_elapsed_ms(start),
                error_summary=str(exc),
            )

        rows = payload.get("data") if isinstance(payload, dict) else None
        if not isinstance(rows, list) or not rows or not isinstance(rows[0], dict):
            return AdapterResult(
                adapter_key=self.adapter_key,
                lookup_target=cve,
                status="no_data",
                summary=f"No EPSS score published for {cve}.",
                limitations="Missing EPSS does not imply safety.",
                http_status=http_status,
                duration_ms=_elapsed_ms(start),
            )

        entry = rows[0]
        try:
            epss_val = float(entry["epss"])
            pct_val = float(entry["percentile"])
        except (KeyError, TypeError, ValueError):
            return AdapterResult(
                adapter_key=self.adapter_key,
                lookup_target=cve,
                status="provider_error",
                summary="FIRST EPSS response missing numeric epss/percentile.",
                http_status=http_status,
                duration_ms=_elapsed_ms(start),
                error_summary="Malformed EPSS numeric fields.",
            )
        if not (0.0 <= epss_val <= 1.0 and 0.0 <= pct_val <= 1.0):
            return AdapterResult(
                adapter_key=self.adapter_key,
                lookup_target=cve,
                status="provider_error",
                summary="FIRST EPSS returned out-of-range probability value.",
                http_status=http_status,
                duration_ms=_elapsed_ms(start),
                error_summary="Out-of-range EPSS values.",
            )
        return AdapterResult(
            adapter_key=self.adapter_key,
            lookup_target=cve,
            status="ok",
            summary=f"EPSS {epss_val * 100:.2f}% (percentile {pct_val * 100:.1f}%).",
            normalized_data={
                "epss_score": epss_val,
                "epss_percentile": pct_val,
                "epss_date": str(entry.get("date") or "") or None,
            },
            limitations="Statistical 30-day probability estimate (source_claim).",
            http_status=http_status,
            duration_ms=_elapsed_ms(start),
        )


class CisaKevAdapter(BaseProviderAdapter):
    """Zero-key CISA KEV catalog adapter (CC0 1.0 Public Domain)."""

    adapter_key = "cisa_kev"
    display_name = "CISA Known Exploited Vulnerabilities"
    allowlisted_hosts = frozenset({"www.cisa.gov"})
    max_response_bytes = CISA_KEV_MAX_BYTES

    def lookup(
        self,
        target: str,
        *,
        transport: httpx.BaseTransport | None = None,
        resolver: ResolverFn = default_dns_resolver,
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
        max_retries: int = DEFAULT_MAX_RETRIES,
    ) -> AdapterResult:
        start = time.monotonic()
        cve = target.strip().upper()
        url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
        try:
            http_status, payload = fetch_json_guarded(
                url,
                allowlisted_hosts=self.allowlisted_hosts,
                transport=transport,
                resolver=resolver,
                timeout_seconds=timeout_seconds,
                max_retries=max_retries,
                max_bytes=self.max_response_bytes,
            )
        except AdapterFetchError as exc:
            return AdapterResult(
                adapter_key=self.adapter_key,
                lookup_target=cve,
                status=exc.status_kind,
                summary=str(exc),
                limitations="KEV feed unavailable; absence does not imply unexploited.",
                http_status=exc.http_status,
                duration_ms=_elapsed_ms(start),
                error_summary=str(exc),
            )

        vulns = payload.get("vulnerabilities") if isinstance(payload, dict) else None
        if not isinstance(vulns, list):
            return AdapterResult(
                adapter_key=self.adapter_key,
                lookup_target=cve,
                status="provider_error",
                summary="CISA KEV payload missing vulnerabilities array.",
                http_status=http_status,
                duration_ms=_elapsed_ms(start),
                error_summary="Invalid KEV JSON schema.",
            )

        match = next(
            (
                v
                for v in vulns
                if isinstance(v, dict) and str(v.get("cveID") or "").strip().upper() == cve
            ),
            None,
        )
        if match is None:
            return AdapterResult(
                adapter_key=self.adapter_key,
                lookup_target=cve,
                status="no_data",
                summary=f"{cve} is not currently listed in CISA KEV catalog.",
                limitations="Absence from KEV does NOT imply a CVE is safe or unexploited.",
                http_status=http_status,
                duration_ms=_elapsed_ms(start),
            )

        cwes = [
            str(c).strip().upper()
            for c in (match.get("cwes") or [])
            if isinstance(c, str) and c.strip().upper().startswith("CWE-")
        ]
        return AdapterResult(
            adapter_key=self.adapter_key,
            lookup_target=cve,
            status="ok",
            summary=f"{cve} confirmed in CISA KEV (due {match.get('dueDate') or 'unspecified'}).",
            normalized_data={
                "is_kev": True,
                "kev_due_date": str(match.get("dueDate") or "") or None,
                "known_ransomware_campaign_use": match.get("knownRansomwareCampaignUse"),
                "cwe_ids": cwes,
                "required_action": match.get("requiredAction"),
            },
            limitations="CISA KEV (CC0 1.0); verify vendor patch availability separately.",
            http_status=http_status,
            duration_ms=_elapsed_ms(start),
        )


def enrich_vulnerability_epss_and_kev(
    db: Session,
    *,
    vuln: Vulnerability,
    org_id: UUID,
    actor_user_id: UUID,
    transport: httpx.BaseTransport | None = None,
    resolver: ResolverFn = default_dns_resolver,
) -> list[AdapterResult]:
    """Run enabled zero-key FIRST EPSS and CISA KEV adapters for a stored CVE."""
    ensure_org_provider_catalog(db, org_id)
    cfgs = {
        r.adapter_key: r
        for r in db.execute(
            select(EnrichmentProviderConfig).where(
                EnrichmentProviderConfig.organization_id == org_id
            )
        )
        .scalars()
        .all()
    }
    now = datetime.now(UTC)
    adapters: tuple[BaseProviderAdapter, ...] = (FirstEpssAdapter(), CisaKevAdapter())
    results: list[AdapterResult] = []

    for adapter in adapters:
        cfg = cfgs.get(adapter.adapter_key)
        if cfg is not None and not cfg.is_enabled:
            results.append(
                AdapterResult(
                    adapter_key=adapter.adapter_key,
                    lookup_target=vuln.cve_id,
                    status="unsupported",
                    summary=f"{adapter.display_name} is disabled by organization admin.",
                )
            )
            continue
        if not check_daily_quota_available(cfg, now=now):
            results.append(
                AdapterResult(
                    adapter_key=adapter.adapter_key,
                    lookup_target=vuln.cve_id,
                    status="quota_exhausted",
                    summary="Daily provider quota exhausted.",
                )
            )
            continue

        res = adapter.lookup(
            vuln.cve_id,
            transport=transport,
            resolver=resolver,
            timeout_seconds=float(cfg.timeout_seconds if cfg else DEFAULT_TIMEOUT_SECONDS),
            max_retries=int(cfg.max_retries if cfg else DEFAULT_MAX_RETRIES),
        )
        record_provider_usage_and_health(
            cfg,
            result_status=res.status,
            error_summary=res.error_summary,
            now=now,
        )
        if res.status == "ok":
            if adapter.adapter_key == "first_epss":
                vuln.epss_score = float(res.normalized_data["epss_score"])  # type: ignore[arg-type]
                vuln.epss_percentile = float(res.normalized_data["epss_percentile"])  # type: ignore[arg-type]
                vuln.epss_date = _parse_iso_dt(res.normalized_data.get("epss_date"))
                vuln.epss_updated_at = now
            elif adapter.adapter_key == "cisa_kev":
                vuln.is_kev = True
                vuln.exploitation_status = "known_exploited"
                due = _parse_iso_dt(res.normalized_data.get("kev_due_date"))
                if due is not None:
                    vuln.kev_due_date = due
                new_cwes = res.normalized_data.get("cwe_ids")
                if isinstance(new_cwes, list) and new_cwes:
                    merged = sorted({*(vuln.cwe_ids or []), *new_cwes})
                    vuln.cwe_ids = merged
        results.append(res)

    record_audit_event(
        db,
        organization_id=org_id,
        actor_user_id=actor_user_id,
        action="enrichment.vulnerability_enriched",
        target_type="vulnerability",
        target_id=str(vuln.id),
        details={
            "cve_id": vuln.cve_id,
            "statuses": {r.adapter_key: r.status for r in results},
        },
    )
    db.commit()
    return results
