# P5 — Provider-Adapter Architecture Hardening & Incremental Enrichment

- **Branch:** `feat/p5-provider-adapter-framework` (stacked on `feat/p4-topic-recommender` @ `6a25c5c`)
- **Migration:** `20261219_0027_provider_adapter_registry.py` (`TABLE_COUNT: 45 -> 46`)
- **Dependencies added:** Zero new Python or npm dependencies (reuses pinned `httpx` + M09 `ssrf.py`)

## Database Schema Changes
- **`intelligence_sources` (+10 cols, hybrid `FORCE RLS` preserved):** `adapter_key`, `auth_mode`, `secret_env_var_name` (uppercase env var name regex only), `terms_url`, `attribution_notice`, `quota_per_minute`, `quota_per_day`, `privacy_classification`, `last_health_status`, `last_health_checked_at`.
- **`vulnerabilities` (+4 cols, hybrid `FORCE RLS` preserved):** `epss_score` (`0..1`), `epss_percentile` (`0..1`), `epss_date`, `epss_updated_at`.
- **`ioc_enrichment_records` (relaxed constraints, `FORCE RLS` preserved):** `provider` accepts slug regex `^[a-z][a-z0-9_]{1,47}$`; `status` accepts `ok|no_data|unsupported|timeout|rate_limited|quota_exhausted|provider_error|partial|error|ssrf_blocked`.
- **`enrichment_provider_configs` (new strictly org-private `FORCE RLS` table):** `uq_enrich_provider_org_key`, `ix_enrich_provider_org_enabled_cat`, 13 `ck_*` constraints, stores env var name references only (zero raw keys).

## 2026 Provider Auth & Terms Verification Matrix
| Group | Adapter Key | Auth Mode / Env Var | Terms / Status Note |
| :--- | :--- | :--- | :--- |
| Zero-Key Active | `dns_doh`, `reverse_dns`, `rdap`, `asn_geo_cymru`, `tls_ct_crtsh` | `none` | Enabled by default; passive DoH/RDAP/CT only |
| Zero-Key Active | `first_epss` (`api.first.org/data/v1/epss`) | `none` | Enabled by default; statistical 30d probability (`source_claim`) |
| Zero-Key Active | `cisa_kev` (`cisa.gov/.../known_exploited_vulnerabilities.json`) | `none` | Enabled by default; **CC0 1.0 Public Domain**, `4 MiB` response cap |
| Free-Key Community | `abusech_threatfox`, `abusech_urlhaus`, `abusech_malwarebazaar` | `api_key_env` (`ABUSECH_AUTH_KEY`) | Disabled by default; 2026 abuse.ch Auth-Key required, Terms of Use & Fair Use (not CC0) |
| Free-Key Community | `nist_nvd_v2` (`services.nvd.nist.gov/rest/json/cves/2.0`) | `api_key_env` (`NVD_API_KEY`) | Disabled by default; `5 req/30s` keyless vs `50 req/30s` w/ key |
| Optional / Inactive | `abusech_feodo_tracker` | `none` | Disabled by default; official blocklist page currently reports empty datasets |
| Optional / Commercial | `virustotal`, `abuseipdb`, `shodan`, `censys`, `alienvault_otx` | `api_key_env`/`bearer_env` | Disabled future slots — zero core-code rewrite required to onboard |

## Security & Privacy Controls
- **Zero raw secrets:** `validate_secret_env_var_name` rejects `sk-`, `AIza`, `ghp_`, whitespace, lowercase, and `>=40`-char mixed-case tokens; `resolve_secret_from_env` reads `os.environ` strictly server-side; API returns boolean `secret_configured` only.
- **Confidential IOC Privacy Gate:** `POST /api/v1/enrichment/iocs/{id}` blocks `tlp_amber_strict`/`tlp_red` indicators from `public_lookup` providers with `409 PRIVACY_CONFIRMATION_REQUIRED` unless `confirm_public_lookup=true`, emitting redacted audit events (`enrichment.privacy_gate_blocked` / `enrichment.public_lookup_confirmed`).
- **SSRF & Quota:** `fetch_json_guarded` enforces HTTPS host allowlist, `follow_redirects=False` (max `2` hops w/ DNS check), bounded retries/timeouts, daily quota tracking (`quota_exhausted`), and honest health transitions (`healthy`/`degraded`/`rate_limited`/`unavailable`/`disabled`).
