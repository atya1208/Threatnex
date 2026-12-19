# THREATNEX — M21 IOC Validation & Classification Architecture

## Overview
M21 implements **IOC Validation & Classification** (`CLASSIFIER_VERSION = "m21.1"`) as a **100% deterministic, offline** analysis engine. Zero live DNS/RDAP/WHOIS/network lookups occur here — live enrichment stays deferred to **M22 (IOC Enrichment Engine)**.

- **Branch:** `feat/m21-ioc-validation-classification` (stacked on `feat/m20-bulk-ioc-import` @ `03e0690`)
- **Migration:** `20261219_0016_ioc_validation_classification.py` (`down_revision = "20261219_0015"`)
- **Budget / Stack:** ₹0, Modular Monolith, pure Python stdlib (`ipaddress`, `math`, `urllib.parse`) + FastAPI + SQLAlchemy 2.x + PostgreSQL + React/TS/Vite.

## Database Schema (`20261219_0016`)
Extended `iocs` (no duplicate IOC table) with `7` derived columns while keeping existing `ENABLE` + `FORCE ROW LEVEL SECURITY` (`iocs_tenant_isolation`) intact:
- `ioc_subtype` (`VARCHAR(48)`, nullable)
- `network_scope` (`VARCHAR(24)`, default `'unknown'`, `ck_iocs_network_scope_valid`: `public|private|loopback|link_local|reserved|not_applicable|unknown`)
- `is_routable` (`BOOLEAN`, nullable — `true`/`false` for IP & IP-literal URLs, `null` for domains/hashes/emails)
- `validation_status` (`VARCHAR(16)`, default `'valid'`, `ck_iocs_validation_status_valid`: `valid|warning|invalid`)
- `validation_warnings` (`JSONB`, default `'[]'`)
- `classification_metadata` (`JSONB`, default `'{}'`)
- `classified_at` (`TIMESTAMPTZ`, nullable)

Indexes added: `ix_iocs_ioc_subtype`, `ix_iocs_network_scope`, `ix_iocs_validation_status`.

## Backend (`backend/app/modules/ioc_classification/`)
- `engine.py`: Pure offline `classify_ioc(raw_value, explicit_type=None)`:
  - **IPv4 / IPv6:** Checks documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`), CGNAT (`100.64.0.0/10`), loopback, link-local, multicast, RFC1918 private, ULA IPv6 (`fc00::/7`), and reserved **before** generic `is_private` so Python `ipaddress` range overlap never misclassifies documentation/CGNAT IPs.
  - **Domains:** Extracts `tld`, `label_count`, `root_domain`, Shannon entropy on left-most label; detects `idn_punycode` (`xn--`), dynamic-DNS suffixes (`duckdns.org`, `ddns.net`, `no-ip.org`, `ngrok.io`, `trycloudflare.com`), and `high_entropy_label` (`entropy >= 3.8`, `len >= 12`).
  - **URLs:** Rejects embedded `@` userinfo; flags `plaintext_http_url`, `non_standard_port`; runs IP scope check on IP-literal hosts (`url_with_ip_host`).
  - **Hashes:** Identifies `md5_hash`/`sha1_hash`/`sha256_hash`; flags `weak_hash_md5`, `weak_hash_sha1`, `empty_file_hash`, `placeholder_hash`.
  - **Emails:** Distinguishes known free webmail providers (`free_webmail_provider`) vs `organizational_email`.
- **Auto-classification Hooks:** Hooked into M19 `POST /api/v1/iocs` and M20 `POST /api/v1/ioc-imports/batches` so every new/imported IOC is automatically classified on ingest.
- `router.py` (`/api/v1/ioc-classification`):
  - `POST /inspect` (1–100 indicators, stateless dry-run, `extra="forbid"`, CSRF + `INTEL_READ`, zero DB writes)
  - `POST /reclassify` (`reclassify_all: bool`, `extra="forbid"`, CSRF + `CASES_MANAGE`, emits `ioc_classification.reclassify_completed`)
  - `GET /summary` (org-scoped counts by status, scope, subtype, top warning codes)
- **Dashboard Integration:** Added `warning_iocs` and `non_routable_iocs` KPIs to `GET /api/v1/dashboard/summary`.

## Frontend
- [IocClassificationView.tsx](file:///home/atyanand/Downloads/threatnexf/THREATNEX-Codespaces-Bootstrap-v0.2.2/threatnex/frontend/src/features/ioc-classification/IocClassificationView.tsx) at protected route `#/ioc-classification`: Org Classification Summary, subtype/warning chips, "Reclassify Stored IOCs" button (hidden for viewers), and Interactive Multi-Indicator Validator & Classifier Workbench (1–100 items, strictly non-clickable defanged `<code>` values, zero `innerHTML`).
- Added "Validate & Classify" shortcut button and `ioc_subtype` / `network_scope` / `warning` badges in `IocManagerView.tsx`.
