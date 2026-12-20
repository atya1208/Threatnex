# M11 — Intelligence Source Registry Testing Report

- **Branch:** `feat/m11-source-registry`
- **Baseline:** `e99b9b6` (`feat/m07-analyst-workspace`)
- **Date (UTC):** `2026-12-19`

## Local QA Commands & Results

| Check | Command | Result | Exit Code |
| :--- | :--- | :--- | :--- |
| Backend Ruff Lint | `uv run --locked ruff check app alembic tests` | `All checks passed!` | `0` |
| Backend Ruff Format | `uv run --locked ruff format --check app alembic tests` | `74 files already formatted` | `0` |
| Backend Unit Tests | `uv run --locked pytest -v -m "not postgres_integration"` | `108 passed, 1 deselected, 1 warning` (`7.54s`) | `0` |
| Alembic `0006` Offline Up/Down | `alembic upgrade 20261219_0005:20261219_0006 --sql` & downgrade | Clean DDL, partial unique indexes, `FORCE RLS`, `4` policies | `0` |
| Frontend Typecheck | `npm run typecheck` | Clean (`tsc --noEmit`) | `0` |
| Frontend ESLint | `npm run lint` | Clean (`eslint src tests`) | `0` |
| Frontend Vitest | `npm run test` | `10 passed (10)` files, `35 passed (35)` tests (`9.55s`) | `0` |
| Frontend Prod Build | `npm run build` | `dist/assets/index-Cj3CJTIb.js` (`305.78 kB`), `1.71s` | `0` |

## Live Neon `m02-test` Verification (`20261219_0005 ↔ 20261219_0006`)
- **Env Safety:** `backend/.env.neon-test` git-ignored (`.gitignore:3:.env.*`), mode `600`, `postgresql+psycopg`, direct non-pooled host, DB `neondb`. *(Zero credentials or unique endpoint hostname recorded.)*
- **DB Identity:** `db=neondb`, `user=neondb_owner`, `PostgreSQL 18.7 (fc890652)`.
- **Alembic Round-Trip:**
  - `current` before: `20261219_0005` (`EXIT=0`)
  - `upgrade head` (`0005 → 0006`): `EXIT=0`
  - `downgrade 20261219_0005`: `EXIT=0`
  - `upgrade head` (`0006`): `EXIT=0`
  - `current` after: `20261219_0006 (head)` (`EXIT=0`)
- **RLS Flags (`pg_class`):** `('intelligence_sources', True, True)`.
- **Policies (`pg_policies`):** `intelligence_sources_delete (DELETE)`, `intelligence_sources_insert (INSERT)`, `intelligence_sources_read (SELECT)`, `intelligence_sources_update (UPDATE)`.
- **Check Constraints (`7`):** `ck_intelligence_sources_category_valid`, `ck_intelligence_sources_last_status_valid`, `ck_intelligence_sources_name_not_blank`, `ck_intelligence_sources_poll_interval_range`, `ck_intelligence_sources_reliability_tier_valid`, `ck_intelligence_sources_source_type_valid`, `ck_intelligence_sources_url_not_blank`.
- **Indexes (`6`):** `ix_intelligence_sources_category_type`, `ix_intelligence_sources_is_enabled`, `ix_intelligence_sources_organization_id`, `pk_intelligence_sources`, `uq_intelligence_sources_org_url`, `uq_intelligence_sources_shared_url`.

## M11-Specific Coverage
- **Backend (`backend/tests/test_sources.py`):** SSRF rejection (`127.0.0.1`, `169.254.169.254`, `file://`, `localhost`, `.local`, embedded credentials) with zero DNS/network calls; viewer read-only (`403`); missing CSRF (`403`); analyst blocked from creating shared sources and seeding global presets (`403`); invalid poll interval & `extra="forbid"` (`422`); create/toggle/update/delete audit events (`source.created`, `source.toggled`, `source.updated`, `source.deleted`); idempotent preset seeding.
- **Updated Tests:** `test_database.py`, `test_system_schema.py` (`20261219_0006`, `6` revisions, `9` tables), `test_rbac_rls.py` (`ACTOR_ROLE_GUC` call count), `test_dashboard_and_settings.py`, and `DashboardView.test.tsx`.
- **Frontend (`frontend/tests/SourcesView.test.tsx`):** `4/4` PASS (unauthenticated prompt, Admiralty Tier A badge + honest `Never fetched` + CSRF toggle, SSRF `422` error display, viewer read-only mode).

## Open / Inherited Items
- `NOBYPASSRLS` runtime role & 2-org RLS query isolation test: remains **`BLOCKED`** on Neon `neondb_owner`.
- Live `pg_dump`/`pg_restore`: **`NOT RUN`**.
- Dev-only npm advisories `DEP-001`–`DEP-003`: **`OPEN`** (`npm audit fix --force` NOT run).
- Non-blocking warning: `StarletteDeprecationWarning` (`httpx` vs `httpx2`).
