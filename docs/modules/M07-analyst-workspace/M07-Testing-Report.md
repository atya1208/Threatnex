# M07 — Analyst Workspace Testing Report

- **Branch:** `feat/m07-analyst-workspace`
- **Baseline:** `e70a3fa` (`feat/m06-m10-dashboard-and-settings`)
- **Date (UTC):** `2026-12-19`

## Local QA Commands & Results

| Check | Command | Result | Exit Code |
| :--- | :--- | :--- | :--- |
| Backend Ruff Lint | `uv run --locked ruff check app alembic tests` | `All checks passed!` | `0` |
| Backend Ruff Format | `uv run --locked ruff format --check app alembic tests` | `68 files already formatted` | `0` |
| Backend Unit Tests | `uv run --locked pytest -v -m "not postgres_integration"` | `99 passed, 1 deselected, 1 warning` (`5.16s`) | `0` |
| Alembic `0005` Offline Up/Down | `alembic upgrade 20261219_0004:20261219_0005 --sql` & downgrade | Clean DDL (zero double-prefixed `ck_*`, `FORCE RLS`, policies) | `0` |
| Frontend Typecheck | `npm run typecheck` | Clean (`tsc --noEmit`) | `0` |
| Frontend ESLint | `npm run lint` | Clean (`eslint src tests`) | `0` |
| Frontend Vitest | `npm run test` | `9 passed (9)` files, `31 passed (31)` tests (`5.61s`) | `0` |
| Frontend Prod Build | `npm run build` | `dist/assets/index-5tA1X7Kn.js` (`291.21 kB`), `1.24s` | `0` |

## Live Neon `m02-test` Verification (`20261219_0004` + `20261219_0005`)
- **Env Safety:** `backend/.env.neon-test` git-ignored (`.gitignore:3:.env.*`), mode `600`, `postgresql+psycopg`, direct non-pooled host, DB `neondb`. *(No credentials or unique endpoint hostname recorded.)*
- **DB Identity:** `db=neondb`, `user=neondb_owner`, `PostgreSQL 18.7 (fc890652)`, owner flags `(rolsuper=False, rolbypassrls=True, rolcreaterole=True)`.
- **Alembic Round-Trip:**
  - `current` before: `20261219_0003` (`EXIT=0`)
  - `upgrade head` (`0003 → 0005`): `EXIT=0`
  - `downgrade 20261219_0003`: `EXIT=0`
  - `upgrade head` (`0005`): `EXIT=0`
  - `current` after: `20261219_0005 (head)` (`EXIT=0`)
- **RLS Flags (`pg_class`):** `('analyst_notes', True, True)`, `('analyst_tasks', True, True)`, `('user_settings', True, True)`.
- **Policies (`pg_policies`):** `analyst_notes_tenant_isolation (ALL)`, `analyst_tasks_tenant_isolation (ALL)`, `user_settings_tenant_isolation (ALL)`.
- **Check Constraints:** all `8` constraints across `user_settings`, `analyst_tasks`, and `analyst_notes` present with exact `ck_<table>_*` names.
- **Disposable `NOBYPASSRLS` Role Probe:** **`BLOCKED`** — `InsufficientPrivilege: permission denied to set role "threatnex_rls_probe"` (rolled back cleanly). Testing real 2-org RLS row filtering requires provisioning a separate Neon-managed login role with `NOBYPASSRLS`.

## M07-Specific Coverage
- **Backend (`backend/tests/test_workspace.py`):** viewer read-only (`403`), missing CSRF (`403`), blank title/content & invalid enum & `extra="forbid"` (`422`), cross-org link/delete (`404`), task/note CRUD audit events (`workspace.task_created`, `workspace.task_updated`, `workspace.task_deleted`, `workspace.note_created`, `workspace.note_deleted`), list filters.
- **Dashboard/Schema:** `test_dashboard_and_settings.py` updated for `open_tasks`, `high_priority_tasks`, `total_notes`; `test_database.py` & `test_system_schema.py` updated for head `20261219_0005` (`5` revisions, `8` tables).
- **Frontend (`frontend/tests/WorkspaceView.test.tsx`):** `4/4` PASS (unauthenticated prompt, tasks/notes load + CSRF-bearing create, viewer read-only mode, HTTP `503` error alert); `DashboardView.test.tsx` `4/4` PASS with M07 KPIs.

## Open / Known Items
- `NOBYPASSRLS` runtime role + live 2-org RLS row-filtering assertion: **`BLOCKED`** on `neondb_owner` (requires separate login role).
- Live `pg_dump`/`pg_restore`: **`NOT RUN`** (local PG client binaries absent).
- Dev-only npm advisories `DEP-001`–`DEP-003`: **`OPEN`** (`npm audit fix --force` NOT run).
- Non-blocking warning: `StarletteDeprecationWarning` (`httpx` vs `httpx2`).
