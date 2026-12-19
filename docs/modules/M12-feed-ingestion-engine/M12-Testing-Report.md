# M12 — Threat Intelligence Feed Engine Testing Report

- **Branch:** `feat/m12-feed-engine`
- **Baseline:** `e3059e2` (`feat/m11-source-registry`)
- **Date (UTC):** `2026-12-19`

## Local QA Commands & Results

| Check | Command | Result | Exit Code |
| :--- | :--- | :--- | :--- |
| Dependency Lock | `uv lock && uv sync --locked --dev` | `httpx` moved to main deps (`38` packages resolved, no version bump) | `0` |
| Backend Ruff Lint | `uv run --locked ruff check app alembic tests` | `All checks passed!` | `0` |
| Backend Ruff Format | `uv run --locked ruff format --check app alembic tests` | `82 files already formatted` | `0` |
| Backend Unit Tests | `uv run --locked pytest -v -m "not postgres_integration"` | `112 passed, 1 deselected, 1 warning` (`7.83s`) | `0` |
| Alembic `0007` Offline Up/Down | `alembic upgrade 20261219_0006:20261219_0007 --sql` & downgrade | Clean DDL, unique constraint, `FORCE RLS`, `8` policies | `0` |
| Frontend Typecheck | `npm run typecheck` | Clean (`tsc --noEmit`) | `0` |
| Frontend ESLint | `npm run lint` | Clean (`eslint src tests`) | `0` |
| Frontend Vitest | `npm run test` | `11 passed (11)` files, `38 passed (38)` tests (`8.33s`) | `0` |
| Frontend Prod Build | `npm run build` | `dist/assets/index-CrO-cdnl.js` (`313.89 kB`), `1.49s` | `0` |

## Live Neon `m02-test` Verification (`20261219_0006 ↔ 20261219_0007`)
- **Env Safety:** `backend/.env.neon-test` git-ignored (`.gitignore:3:.env.*`), mode `600`, `postgresql+psycopg`, direct non-pooled host, DB `neondb`. *(Zero credentials or unique endpoint hostname recorded.)*
- **DB Identity:** `db=neondb`, `user=neondb_owner`, `PostgreSQL 18.7 (fc890652)`.
- **Alembic Round-Trip:** `20261219_0006` → `upgrade head` (`0007`) → `downgrade 20261219_0006` → `upgrade head` (`20261219_0007 (head)`), all `EXIT=0`.
- **RLS Flags (`pg_class`):** `('feed_fetch_runs', True, True)`, `('intelligence_items', True, True)`.
- **Policies (`pg_policies`):** `8` total (`read`, `insert`, `update`, `delete` on both tables).
- **Check Constraints (`10`):** `5` on `feed_fetch_runs`, `5` on `intelligence_items` (exact `ck_<table>_*` names).
- **Indexes (`9`):** all expected indexes incl. `uq_intelligence_items_source_canonical_url` and `ix_feed_fetch_runs_source_started`.

## M12-Specific Test Coverage
- **Backend (`backend/tests/test_feeds.py`):** zero live internet calls (`httpx.MockTransport` + stub resolver). Covers RSS 2.0 (HTML/script stripping), Atom 1.0 (null `published_at` preserved), CISA KEV JSON, XXE/`<!DOCTYPE` rejection, SSRF redirect to `169.254.169.254`, HTTP `429` → `rate_limited`, timeout, `2 MiB` cap logic, idempotent re-ingestion skipping duplicates, provenance snapshot + `source_claim` default, audit events, viewer `403`, missing CSRF `403`, and analyst blocked from fetching shared sources (`403`).
- **Frontend (`frontend/tests/FeedsView.test.tsx`):** `3/3` PASS (unauthenticated prompt, safe `noopener noreferrer` links + `source_claim` + `rate_limited` + `Published: Not provided` + CSRF batch fetch, viewer controls hidden).
- **Updated Tests:** `test_database.py`, `test_system_schema.py` (`20261219_0007`, `7` revisions, `11` tables), `test_dashboard_and_settings.py`, and `DashboardView.test.tsx`.

## Open / Inherited Items
- `NOBYPASSRLS` runtime role & 2-org RLS query isolation test: remains **`BLOCKED`** on Neon `neondb_owner`.
- Live `pg_dump`/`pg_restore`: **`NOT RUN`**.
- Dev-only npm advisories `DEP-001`–`DEP-003`: **`OPEN`** (`npm audit fix --force` NOT run).
- Non-blocking warning: `StarletteDeprecationWarning` (`httpx` vs `httpx2`).
