# THREATNEX — M22 IOC Enrichment Engine Architecture

## Scope
**M22 (IOC Enrichment Engine)** adds passive, zero-API-key, ₹0-budget enrichment for org-private IOCs (`M19`) using the already-pinned `httpx` client and M09 SSRF guard (`app/modules/security/ssrf.py`). Explainable risk scoring remains deferred to **M23 (Reputation & Risk Assessment)**.

## Database Schema (`20261219_0017_ioc_enrichment.py`)
1. **`ioc_enrichment_records`** (strictly org-private, `ENABLE` + `FORCE ROW LEVEL SECURITY`, policy `ioc_enrichment_records_tenant_isolation` `FOR ALL`):
   - Foreign keys: `organization_id -> organizations.id (CASCADE)`, `ioc_id -> iocs.id (CASCADE)`, `triggered_by_user_id -> users.id (SET NULL)`.
   - Fields: `provider` (`dns_doh`|`reverse_dns`|`rdap`|`asn_geo_cymru`|`tls_ct_crtsh`), `lookup_target`, `status` (`ok`|`no_data`|`unsupported`|`timeout`|`rate_limited`|`error`|`ssrf_blocked`), `summary`, `normalized_data` (`JSONB`), `limitations`, `epistemic_label` (default `source_claim`), `http_status`, `duration_ms` (`>= 0`), `queried_at`, `expires_at`, `created_at`, `updated_at`.
   - `5` short-named `ck_*` constraints (`provider_valid`, `lookup_target_not_blank`, `status_valid`, `epistemic_label_valid`, `duration_ms_non_negative`).
   - `3` indexes: `ix_ioc_enrich_records_org_ioc_queried`, `ix_ioc_enrich_records_ioc_prov_queried`, `ix_ioc_enrich_records_status`.
2. **`ioc_enrichment_runs`** (strictly org-private, `ENABLE` + `FORCE ROW LEVEL SECURITY`, policy `ioc_enrichment_runs_tenant_isolation` `FOR ALL`):
   - Tracks `providers_requested`, `status` (`ok`|`partial`|`unavailable`|`error`), `succeeded_count`, `no_data_count`, `unsupported_count`, `failed_count`, `duration_ms`, `started_at`, `finished_at`.
   - `6` short-named `ck_*` constraints and `2` indexes (`ix_ioc_enrich_runs_org_started`, `ix_ioc_enrich_runs_ioc_started`).

## Backend (`backend/app/modules/enrichment/`)
- **`providers.py`**: Strictly allowlisted HTTPS initial hosts (`dns.google`, `rdap.org`, `crt.sh`), `follow_redirects=False` with manual loop (max `2` hops), M09 `validate_outbound_url` & `validate_redirect_target` (`resolve_dns=True`), `8s` timeout, `1 MiB` response cap, `User-Agent: THREATNEX/0.3`.
  - `dns_doh`: DoH JSON (`A`, `AAAA`, `MX`, `NS`, `TXT`) for `domain`, `url` host, and `email` domain (flagged as domain-only lookup).
  - `reverse_dns`: DoH PTR (`in-addr.arpa` / `ip6.arpa`) for public routable `ipv4`/`ipv6`.
  - `rdap`: RFC 9083 RDAP JSON (`/ip/...` or `/domain/...`) for public IPs, domains, URL hosts, and email domains.
  - `asn_geo_cymru`: Team Cymru BGP/ASN DoH TXT (`origin[6].asn.cymru.com` + `AS<asn>.asn.cymru.com`); explicit limitation notes country-level RIR/BGP scope only (no city-level GeoIP).
  - `tls_ct_crtsh`: Passive Certificate Transparency (`crt.sh/?q=...&output=json`) without active C2 contact.
- **OPSEC & Data Integrity**:
  - Non-routable/RFC1918/loopback/link-local/CGNAT/documentation/reserved IPs (direct or IP-literal URL host) NEVER trigger outbound requests (`status='unsupported'`).
  - Hash IOCs (`md5`/`sha1`/`sha256`) record `status='unsupported'` honestly with zero-key limitation.
  - `24h` TTL caching reuses non-expired `ok` records when `force_refresh=False` (`served_from_cache=True`).
- **API (`/api/v1/enrichment`)**: `GET /providers`, `POST /iocs/{ioc_id}` (CSRF + `CASES_MANAGE`, emits redacted `enrichment.ioc_completed` audit event), `GET /iocs/{ioc_id}`, `GET /runs`.
- **Dashboard (`GET /api/v1/dashboard/summary`)**: Adds `enriched_iocs` and `enrichment_failures`.

## Frontend (`frontend/src/features/enrichment/EnrichmentView.tsx`)
- Protected route `#/enrichment` plus `Enrich` shortcut button in `IocManagerView.tsx` (`#/enrichment?ioc=<id>`).
- Provider Catalog cards (`₹0 / Zero-API-Key`), IOC selector, provider checkboxes, `Force refresh`, viewer-hidden `Run Enrichment` button, explicit **Data Integrity Notice** banner whenever any provider is unavailable/unsupported/failed, non-clickable defanged/plain-text `<code>` rendering (`0` clickable indicator links, zero `innerHTML`, zero tokens in `localStorage`), and Recent Enrichment Runs list.
