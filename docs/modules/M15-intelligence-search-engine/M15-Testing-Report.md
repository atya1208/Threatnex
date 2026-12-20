# M15 — Intelligence Search Engine Testing Report

- **Branch:** `feat/m15-intelligence-search`
- **Baseline:** `53f5719` (`feat/m14-global-intelligence-feed`)
- **Date (UTC):** `2026-12-19`

## Local QA Commands & Results

| Check | Command | Result | Exit Code |
| :--- | :--- | :--- | :--- |
| Backend Ruff Lint | `uv run --locked ruff check app alembic tests` | `All checks passed!` | `0` |
| Backend Ruff Format | `uv run --locked ruff format --check app alembic tests` | `103 files already formatted` | `0` |
| Backend Unit Tests | `uv run --locked pytest -v -m "not postgres_integration"` | `122 passed, 1 deselected, 1 warning` (`8.43s`) | `0` |
| Alembic `0010` Offline Up/Down | `alembic upgrade 20261219_0009:20261219_0010 --sql` & downgrade | Clean DDL (zero double prefixes, GIN FTS, `FORCE RLS`) | `0` |
| Frontend Typecheck | `npm run typecheck` | Clean (`tsc --noEmit`) | `0` |
| Frontend ESLint | `npm run lint` | Clean (`eslint src tests`) | `0` |
| Frontend Vitest | `npm run test` | `14 passed (14)` files, `47 passed (47)` tests (`9.88s`) | `0` |
| Frontend Prod Build | `npm run build` | `dist/assets/index-DbnGWuMr.js` (`353.32 kB`), `1.48s` | `0` |

## Live Neon `m02-test` Verification (`20261219_0009 ↔ 20261219_0010`)
- **Env Safety:** `backend/.env.neon-test` git-ignored (`.gitignore:3:.env.*`), mode `600`, `postgresql+psycopg`, direct non-pooled host, DB `neondb`. *(Zero credentials or unique endpoint hostname recorded.)*
- **DB Identity:** `db=neondb`, `user=neondb_owner`, `PostgreSQL 18.7 (fc890652)`.
- **Alembic Round-Trip:** `20261219_0009` → `upgrade head` (`0010`) → `downgrade 20261219_0009` → `upgrade head` (`20261219_0010 (head)`), all `EXIT=0`.
- **FTS GIN Indexes:** `ix_certin_advisories_fts`, `ix_intelligence_items_fts`.
- **RLS Flags (`pg_class`):** `('saved_searches', True, True)`.
- **Policies (`pg_policies`):** `saved_searches_tenant_isolation (ALL)`.
- **Check Constraints:** `ck_saved_searches_name_not_blank`.
- **Read-Only `websearch_to_tsquery` Smoke Queries:**
  - `intelligence_items`: `(0, "'ransomwar' & 'apach'")`
  - `certin_advisories`: `(0, "'civn' <-> '-2026' <-> '-0001' & 'vulner'")`

## M15-Specific Coverage
- **Backend (`backend/tests/test_search.py`):** query token extraction & SQLi-string safety (`'; DROP TABLE ...`), unified `intelligence_items` + `certin_advisories` search with provenance (`published_at=None` preserved, `source_claim`) & facets, saved-search CRUD + CSRF `403` + viewer `403` + `extra="forbid"` `422` + audit events (`search.saved_created`, `search.saved_deleted`).
- **Frontend (`frontend/tests/SearchView.test.tsx`):** `3/3` PASS (unauthenticated prompt, unified results with safe `<mark>` highlighting + `Published: Not provided` + CSRF preset creation, viewer controls hidden).
- **Updated Tests:** `test_database.py`, `test_system_schema.py` (`20261219_0010`, `10` revisions, `13` tables), `test_dashboard_and_settings.py`.

## Open / Inherited Items
- `NOBYPASSRLS` runtime role & 2-org RLS query isolation test: remains **`BLOCKED`** on Neon `neondb_owner`.
- Live `pg_dump`/`pg_restore`: **`NOT RUN`**.
- Dev-only npm advisories `DEP-001`–`DEP-003`: **`OPEN`** (`npm audit fix --force` NOT run).
- Non-blocking warning: `StarletteDeprecationWarning` (`httpx` vs `httpx2`).
