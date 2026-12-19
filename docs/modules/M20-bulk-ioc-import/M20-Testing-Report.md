# THREATNEX — M20 Bulk IOC Import Testing Report

## Summary
- **Branch:** `feat/m20-bulk-ioc-import` (stacked on `feat/m19-ioc-manager` @ `3194561`)
- **Migration Head:** `20261219_0015` (`15` revisions, `21` tables incl. `alembic_version`)
- **Overall Result:** **PASS**

## Automated QA Results

| Check | Command | Result | Exit Code |
| :--- | :--- | :--- | :--- |
| Backend Lint | `uv run --locked ruff check app alembic tests` | `All checks passed!` | `0` |
| Backend Format | `uv run --locked ruff format --check app alembic tests` | `137 files already formatted` | `0` |
| Backend Unit Suite | `uv run --locked pytest -v -m "not postgres_integration"` | **`163 passed, 1 deselected, 1 warning`** in `13.85s` | `0` |
| Offline Alembic DDL (upgrade) | `uv run --locked alembic upgrade 20261219_0014:20261219_0015 --sql` | Clean SQL, zero double-prefixed `ck_*` names | `0` |
| Offline Alembic DDL (downgrade) | `uv run --locked alembic downgrade 20261219_0015:20261219_0014 --sql` | Clean rollback SQL, policies dropped cleanly | `0` |
| Frontend Typecheck | `npm run typecheck` (`tsc --noEmit`) | Zero errors | `0` |
| Frontend Lint | `npm run lint` (`eslint src tests`) | Zero errors | `0` |
| Frontend Unit Suite | `npm run test` (`vitest run`) | **`19 passed (19)` files, `62 passed (62)` tests** in `14.09s` | `0` |
| Frontend Build | `npm run build` (`tsc --noEmit && vite build`) | `dist/assets/index-CB_nhCRK.js` **`422.70 kB`** (`106.84 kB` gzip) in `1.99s` | `0` |

> Non-blocking warning: `StarletteDeprecationWarning: Using httpx with starlette.testclient is deprecated; install httpx2 instead.` (`fastapi/testclient.py:1`).

## New M20 Test Coverage
- **`backend/tests/test_ioc_imports.py` (`5` tests):**
  - `infer_ioc_type` for all 8 types including defanged notations.
  - TXT (`#` comments, optional `type,value`) + CSV (`csv.DictReader`, semicolon tags), exact `500`-row boundary PASS & `501`-row rejection.
  - `execute_bulk_import`: `skip` mode isolates invalid rows without aborting valid rows, handles intra-batch & existing-DB duplicates, emits `ioc_import.batch_completed`; `merge_sighting` increments `sighting_count`, merges tags, and preserves original `source_name` & `first_seen_at`.
  - Formula-safe defanged batch CSV export (`'=` / `'+`).
  - RBAC/CSRF/SSRF guards: viewer `403` on `/batches`, missing CSRF `403` on `/preview`, SSRF `source_reference_url` `422`.
- **`frontend/tests/BulkImportView.test.tsx` (`3` tests):**
  - Unauthenticated sign-in prompt.
  - Dry-run preview sends `X-CSRF-Token`, renders defanged rows strictly non-clickably (`0` `<a>` tags), shows pseudo-domain error note.
  - Viewer keeps `Validate Preview` and hides `Run Bulk Import`.
- **Updated existing tests:** `test_database.py`, `test_system_schema.py`, `test_dashboard_and_settings.py`, `DashboardView.test.tsx`.

## Live Neon `m02-test` Verification
- **Safety Pre-check:** `git check-ignore -v backend/.env.neon-test` (`.gitignore:3:.env.*`), mode `600`, `postgresql+psycopg://`, non-pooled host, `neondb / neondb_owner` (no secrets or endpoint hostname logged).
- **Server:** `PostgreSQL 18.7 (fc890652) on aarch64-unknown-linux-gnu`
- **Round-Trip:** `20261219_0014` → `upgrade head` (`20261219_0015`) → `downgrade 20261219_0014` → `upgrade head` (`20261219_0015 (head)`) — all `EXIT=0`.
- **Live Inspection:**
  - `TABLE_COUNT: 21`
  - `ioc_import_batches`: `RLS_FLAGS: (True, True)`, `ioc_import_batches_tenant_isolation` (`ALL`), `16` short-named `ck_*` constraints, `3` indexes.
  - `ioc_import_items`: `RLS_FLAGS: (True, True)`, `ioc_import_items_tenant_isolation` (`ALL`), `2` short-named `ck_*` constraints, `4` indexes.

## Inherited Open Items
- `NOBYPASSRLS` runtime role & 2-org RLS query isolation probe: **`BLOCKED`** on Neon `neondb_owner` (`rolbypassrls=True`).
- Live `pg_dump` / `pg_restore`: **`NOT RUN`** (local PG client binaries absent).
- Dev-only npm audit findings `DEP-001`–`DEP-003` (`@vitest/mocker`, `vitest`, `tinypool`): **`OPEN`** (`npm audit fix --force` not run).
