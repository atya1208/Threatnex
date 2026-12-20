# THREATNEX — M20 Bulk IOC Import Architecture

## Overview
M20 adds an org-private **Bulk IOC Import** workflow supporting `.txt` and `.csv` payloads **without adding any new Python dependencies** (the frontend reads local files with `File.text()` up to `512 KiB` and sends JSON with CSRF). Full classification/enrichment engines remain deferred to M21–M23.

- **Branch:** `feat/m20-bulk-ioc-import` (stacked on `feat/m19-ioc-manager` @ `3194561`)
- **Migration:** `20261219_0015_bulk_ioc_import.py` (`down_revision = "20261219_0014"`)
- **Budget / Stack:** ₹0, Modular Monolith, pure Python stdlib (`csv`, `ipaddress`, `re`) + FastAPI + SQLAlchemy 2.x + PostgreSQL + React/TS/Vite.

## Database Schema (`20261219_0015`)
- **`ioc_import_batches`** (strictly org-private, `ENABLE` + `FORCE ROW LEVEL SECURITY` + `ioc_import_batches_tenant_isolation`):
  - Defaults & options: `source_name`, `source_reference_url`, `input_format` (`txt`|`csv`), `filename`, `on_duplicate` (`skip`|`merge_sighting`), `default_severity`, `default_confidence` (`0..100`), `default_classification`, `default_epistemic_label`, `default_tags`.
  - Status & counters: `status` (`pending`|`processing`|`completed`|`completed_with_errors`|`failed`), `total_rows` (`0..500`), `created_count`, `merged_count`, `duplicate_count`, `invalid_count`, `failed_count`, `pending_count`, `duration_ms`, `started_at`, `finished_at`.
  - `16` short-named `ck_*` constraints, indexes on `(organization_id, created_at)` and `(status)`.
- **`ioc_import_items`** (strictly org-private, `ENABLE` + `FORCE ROW LEVEL SECURITY` + `ioc_import_items_tenant_isolation`):
  - `batch_id` FK → `ioc_import_batches.id` CASCADE, `row_number` (`>= 1`), `raw_value`, `detected_ioc_type`, `normalized_value`, `defanged_value`, `item_status` (`pending`|`created`|`merged`|`duplicate`|`invalid`|`failed`), `error_message`, `ioc_id` FK → `iocs.id` SET NULL.
  - `2` short-named `ck_*` constraints, indexes on `(batch_id, row_number)`, `(batch_id, item_status)`, and `(organization_id, created_at)`.

## Backend (`backend/app/modules/ioc_imports/`)
- `parser.py`: `MAX_BATCH_ROWS = 500`, `MAX_PAYLOAD_BYTES = 512 * 1024`.
  - `infer_ioc_type`: refangs in memory and resolves `url` → `email` → `ipv4` → `ipv6` → `sha256` → `sha1` → `md5` → `domain`, then delegates validation/normalization/defanging to M19 `validate_and_normalize_ioc`.
  - TXT skips blanks/`#` comments and supports optional `type,value`.
  - CSV uses stdlib `csv.DictReader` requiring `value` header with optional `ioc_type`, `source_name`, `source_reference_url`, `severity`, `confidence`, `classification`, `tags` (`;` or `|` delimited), and `description`.
- `service.py`:
  - `preview_bulk_import`: stateless dry-run (checks syntax, inferred type, intra-batch & existing-DB duplicates, M09 SSRF check `resolve_dns=False`; zero DB writes).
  - `execute_bulk_import`: persists batch + per-row outcomes safely; tracks intra-batch keys in memory so repeated rows in the same batch never crash unique constraints; preserves existing `source_name` & `first_seen_at` on `merge_sighting`; emits `ioc_import.batch_completed` audit event.
  - `render_batch_items_csv`: defanged-value export with M19 `neutralize_csv_cell`.
- `router.py` (`/api/v1/ioc-imports`): `POST /preview`, `POST /batches` (`201`), `GET /batches`, `GET /batches/{batch_id}` (filterable by `item_status`), `GET /batches/{batch_id}/export` (`attachment`).
- **Dashboard Integration:** Added `total_import_batches` KPI to `GET /api/v1/dashboard/summary`.

## Frontend (`frontend/src/features/ioc-imports/BulkImportView.tsx`)
- Protected route `#/ioc-import` + "Bulk Import" button inside `IocManagerView.tsx`.
- Local `.txt`/`.csv` file picker (`File.text()` with `512 KiB` client check) + paste textarea, format toggle, defaults, Validate Preview & Run Bulk Import (Run button hidden for viewers), counter strip, filterable per-row results table (`defanged_value` strictly non-clickable `<code>` text), safe CSV export, and Recent Import Batches history.
