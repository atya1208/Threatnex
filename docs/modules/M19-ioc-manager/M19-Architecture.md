# THREATNEX — M19 IOC Manager Architecture

## Overview
M19 begins **Phase 3 (IOC Management & Threat Enrichment)** by introducing an org-private **IOC Manager** supporting strict offline validation, canonical normalization, defanged storage/display, duplicate sighting merges, provenance links, and formula-safe defanged CSV export. Bulk CSV/TXT import is deferred to M20; enrichment engines remain deferred to M21–M23.

- **Branch:** `feat/m19-ioc-manager` (stacked on `feat/m18-bookmark-archive` @ `8a9f081`)
- **Migration:** `20261219_0014_ioc_manager.py` (`down_revision = "20261219_0013"`)
- **Budget / Stack:** ₹0, Modular Monolith, pure Python stdlib + FastAPI + SQLAlchemy 2.x + PostgreSQL + React/TS/Vite.

## Database Schema (`20261219_0014`)
### `iocs` Table (Strictly Org-Private)
- `id` UUID PK, `organization_id` (non-null FK → `organizations.id` CASCADE), `created_by_user_id` (nullable FK → `users.id` SET NULL).
- Indicator fields (immutable on `PATCH`): `ioc_type` (`ipv4`|`ipv6`|`domain`|`url`|`md5`|`sha1`|`sha256`|`email`), `raw_value`, `normalized_value`, `defanged_value`.
- Provenance: `source_name`, optional `source_reference_url`, optional FKs `intelligence_item_id` & `certin_advisory_id` (`ON DELETE SET NULL`).
- Triage & metadata: `status` (`new`|`active`|`monitoring`|`benign`|`false_positive`|`expired`|`archived`), `severity`, `confidence` (`0..100`), `classification` (TLP, default `tlp_amber`), `epistemic_label` (default `source_claim`), `tags` (JSONB), `description`, `first_seen_at` (nullable — never fabricated), `last_seen_at` (nullable), `sighting_count` (`>= 1`).
- `11` short-named `ck_*` constraints, unique index `uq_iocs_org_type_normalized` (`organization_id`, `ioc_type`, `normalized_value`), `5` lookup indexes.
- `ENABLE` + `FORCE ROW LEVEL SECURITY` with fail-closed policy `iocs_tenant_isolation` (`FOR ALL`).

## Backend (`backend/app/modules/iocs/`)
- `validator.py`: Pure offline refanging/validation/normalization/defanging for all 8 IOC types (rejects invalid octets, malformed IPv6, file-extension pseudo-domains like `.exe`/`.pdf`, non-`http(s)` URLs, wrong hash lengths, control chars/whitespace) plus `neutralize_csv_cell` (prefixes leading `=`, `+`, `-`, `@`, `\t`, `\r` with `'`).
- `service.py`: `create_or_merge_ioc` (`on_duplicate='reject'` → `409 Conflict` w/ existing `ioc_id`; `'merge_sighting'` increments `sighting_count`, updates `last_seen_at`, merges deduplicated tags without overwriting `source_name` or `first_seen_at`), M09 static SSRF guard (`resolve_dns=False`) on optional `source_reference_url`, `update_ioc`, `compute_ioc_facets`, and `render_iocs_csv`.
- `router.py` (`/api/v1/iocs`): `GET /export` (attachment CSV, defanged by default), `GET /`, `GET /{id}`, `POST /` (`201`/`200`/`409`), `PATCH /{id}` (`extra="forbid"` keeps indicator values immutable), `DELETE /{id}` (`204`).
- **Dashboard Integration:** Added `total_iocs` and `high_critical_iocs` KPIs to `GET /api/v1/dashboard/summary`.

## Frontend (`frontend/src/features/iocs/IocManagerView.tsx`)
- Protected route `#/iocs` inside M05 shell.
- KPI strip, type breakdown chips, filter bar, safe Defanged CSV Export button.
- Create IOC form (raw or defanged paste, `reject`/`merge_sighting` mode — hidden for viewers).
- IOC cards render `defanged_value` strictly as non-clickable `<code>` text (**never** wrapped in `<a>`), Copy Defanged button, honest `Not provided` for null timestamps, safe `rel="noopener noreferrer"` link **only** for `source_reference_url`, and viewer-hidden Edit/Delete controls. Zero `innerHTML`, zero tokens in `localStorage`.
