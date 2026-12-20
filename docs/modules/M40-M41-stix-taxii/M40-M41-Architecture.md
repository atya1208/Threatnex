# M40 & M41 — STIX 2.1 Import/Export & TAXII 2.1 Integration: Architecture Brief

| Field | Value |
| :--- | :--- |
| **Modules** | M40 (STIX 2.1 Import/Export) & M41 (TAXII 2.1 Integration) (`P6.4`) |
| **Branch** | `feat/m40-m41-stix-taxii` (stacked on `feat/m38-m39-ai-assistant-local-ai` @ `c1576bb`) |
| **Migration** | `20261219_0031_stix_taxii.py` (`TABLE_COUNT: 53 -> 55`) |
| **Dependencies** | Zero new Python or npm dependencies (pure Python STIX 2.1 codec + pinned `httpx` + M09 `ssrf.py`) |

## 1. Database Schema (`20261219_0031`)
Both tables are strictly org-private with `ENABLE` + `FORCE ROW LEVEL SECURITY` (`*_tenant_isolation`, `FOR ALL`):
- **`taxii_connections`**: `name`, `api_root_url` (HTTPS + M09 SSRF guard), `collection_id`, `auth_mode` (`none|basic_env|bearer_env`), `secret_env_var_name` (uppercase env-var ref only), `is_enabled` (default `false`), `poll_interval_minutes` (`15..10080`), `last_added_after`, `last_status` (`never|ok|error|disabled`), `last_polled_at`, `last_error_summary`. Unique index: `uq_taxii_conn_org_name`; lookup index: `ix_taxii_conn_org_enabled`.
- **`stix_exchange_runs`**: `direction` (`import|export|taxii_poll`), `connection_id` (`ON DELETE SET NULL`), `status` (`ok|partial|error`), `objects_total`, `objects_imported`, `objects_skipped`, `objects_exported`, `bundle_id`, `error_summary`. Lookup index: `ix_stix_runs_org_created`.

## 2. Backend Module (`backend/app/modules/stix_taxii/`)
- **`stix_codec.py`**: Pure offline STIX 2.1 bundle serializer/parser (`max_objects=500`, deterministic `uuid5` IDs, IPv4/IPv6/domain/URL/SHA256/SHA1/MD5 STIX patterns, TLP marking refs, provenance/epistemic extensions). Idempotent import maps `indicator`, `threat-actor`, `malware`, `campaign`, and `vulnerability` into org-private records while skipping unsupported types cleanly.
- **`taxii_client.py`**: Bounded TAXII 2.1 client (`Accept: application/taxii+json;version=2.1`, HTTPS + M09 SSRF guard, `follow_redirects=False`, env-var-only secrets, `2 MiB` response cap).
- **`router.py`** (mounted at `/api/v1/stix-taxii`): `POST /export`, `POST /import`, `GET/POST/PATCH/DELETE /connections`, `POST /connections/{id}/poll`, `GET /runs`.
- **Dashboard Hook**: `stix_exchange_runs_total` KPI.

## 3. Frontend (`frontend/src/features/stix-taxii/StixTaxiiView.tsx`)
- Lazy route `#/stix-taxii` under `Collection` group (`p6-stix` chunk), indexed in Ctrl+K `CommandPalette`.
- Export entity checkboxes + Download STIX 2.1 JSON, Import file/paste + summary, TAXII 2.1 connections panel (zero password/API-key inputs, `secret_configured` pill, admin Add/Toggle/Delete, analyst Poll Now), Exchange History table.
