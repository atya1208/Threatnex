# THREATNEX — Feed Terms, Retention & Attribution Register

Aligned with:
- [source_catalog_v2.json](../../backend/app/data/source_catalog_v2.json) (**92** entries across Tiers 1–6)
- [intel_catalog_v2.json](../../backend/app/data/intel_catalog_v2.json) (**158** deduplicated entries merged across repo catalogs, registries & 9 hunting/enrichment categories)

---

## 1. Tier-Level Governance Summary

| Tier | Count (`source_catalog_v2.json`) | Scope | Ingestion Mode | Raw TTL Policy | API Key / Gate | PII Rule | Redistribution |
| :--- | :---: | :--- | :--- | :--- | :--- | :--- | :--- |
| **Tier 1** | **20** | India & Global CERTs, regulators, CVE/KEV/NVD | `rss_or_api` / `manual_or_api_gated` | Policy-retained (advisory) | Mostly keyless (`NVD_API_KEY` optional) | Standard redaction | Preserve official attribution & link |
| **Tier 2** | **30** | Vendor PSIRTs, OS, Cloud & Identity | `rss_or_api` / `manual_or_api_gated` | Policy-retained (advisory) | Mostly keyless (some portal/API gated) | Standard redaction | Preserve vendor copyright & advisory ID |
| **Tier 3** | **7** | OT / ICS vendor advisories | `rss_or_api` / `manual_or_api_gated` | Policy-retained (advisory) | Keyless / portal gated | Standard redaction | Preserve OT advisory reference & caveats |
| **Tier 4** | **14** | Exploits, abuse & IOC telemetry | `rss_or_api` / `enrichment_only` / `manual_or_api_gated` | **`48–72` hours raw TTL** (`raw_ttl_hours`) | BYO keys optional (`ABUSECH_AUTH_KEY`, `OTX_API_KEY`, `GREYNOISE_API_KEY`) | Standard redaction | No raw bulk resale; defang IOCs in reports |
| **Tier 5** | **16** | Threat research blogs & security media | `rss_or_api` | Policy-retained (metadata/link) | Keyless RSS/Atom | Standard redaction | Summary + link attribution only; no full-text mirroring |
| **Tier 6** | **5** | India DPI context (UIDAI, DigiLocker, GSTN, Income Tax India, NIC) | `ops_context` | Policy-retained (context only) | Public awareness only | **`pii_prohibited: true`** | No citizen/personal data collection or storage |

---

## 2. Caching & Enrichment Provider Rules

- **Default Enrichment Cache TTL:** `86400` seconds (24 hours) as surfaced by `GET /api/v1/enrichment/integrations-status`.
- **Zero-Key Fallback:** Platform operates offline/passively when optional BYO keys (`ABUSECH_AUTH_KEY`, `VT_API_KEY`, `GREYNOISE_API_KEY`, `ABUSEIPDB_API_KEY`, `SHODAN_API_KEY`, `OTX_API_KEY`, `URLSCAN_API_KEY`) are unset.
- **Secret Handling:** Keys are read strictly from server environment variables, optionally encrypted with AES-256-GCM (`enc:v1:`), and always masked (`****XXXX`) in API status responses.

---

## 3. Compliance & TLP Guardrails

1. **Defanged IOCs:** All exported reports, drawers, and briefings render indicators defanged (`hxxp://`, `[.]`, `[@]`).
2. **TLP Enforcement:** `TLP:RED` records are hard-blocked from default exports; `TLP:AMBER` requires explicit opt-in gating.
3. **Non-Attribution Caveat:** IP geolocation alone never confirms targeting or attribution.
4. **Tier 6 PII Prohibition:** Zero Aadhaar, PAN, GSTIN, or individual citizen identifiers may be ingested or stored under Tier 6 context sources.
