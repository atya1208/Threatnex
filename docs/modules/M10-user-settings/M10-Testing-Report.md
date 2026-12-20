# M10 — User Settings Testing Report

- **Branch:** `feat/m06-m10-dashboard-and-settings`
- **Baseline:** `b8ad437` (`feat/m08-m05-audit-and-shell`)
- **Date (UTC):** `2026-12-19`

## Commands & Results

| Check | Command | Result | Exit Code |
| :--- | :--- | :--- | :--- |
| Backend Ruff Lint | `uv run --locked ruff check app alembic tests` | `All checks passed!` | `0` |
| Backend Ruff Format | `uv run --locked ruff format --check app alembic tests` | `63 files already formatted` | `0` |
| Backend Unit Tests | `uv run --locked pytest -v -m "not postgres_integration"` | `95 passed, 1 deselected, 1 warning` (`5.42s`) | `0` |
| Alembic `0004` Offline Up | `uv run --locked alembic upgrade 20261219_0003:20261219_0004 --sql` | Clean DDL (`ck_user_settings_*`, `FORCE RLS`, policy) | `0` |
| Alembic `0004` Offline Down | `uv run --locked alembic downgrade 20261219_0004:20261219_0003 --sql` | Clean policy/index/table drop | `0` |
| Frontend Typecheck | `npm run typecheck` | Clean (`tsc --noEmit`) | `0` |
| Frontend ESLint | `npm run lint` | Clean (`eslint src tests`) | `0` |
| Frontend Vitest | `npm run test` | `8 passed (8)` files, `27 passed (27)` tests (`6.90s`) | `0` |
| Frontend Prod Build | `npm run build` | `dist/assets/index-DDd3Hf7c.js` (`277.96 kB`), `1.41s` | `0` |

## M10-Specific Test Coverage
- **Backend (`backend/tests/test_dashboard_and_settings.py`):**
  - `test_settings_me_defaults_and_org_required`: default response when row absent; `403` when `organization_id` is `None`.
  - `test_settings_patch_requires_csrf`: missing CSRF returns `403`.
  - `test_settings_patch_validates_and_persists_with_audit`: rejects invalid timezone (`Mars/Olympus_Mons`), theme (`neon`), density (`gigantic`), and extra field (`role`) with `422`; valid update creates row, commits, and records `settings.updated` audit event.
- **Schema & Migration (`test_database.py`, `test_system_schema.py`):** updated for `user_settings` table and revision head `20261219_0004` (`4` revisions).
- **Frontend (`frontend/tests/SettingsView.test.tsx`):** `3/3` tests PASS (unauthenticated prompt, loads + saves via CSRF-bearing `PATCH` + calls `onPreferencesApplied`, HTTP `422` error alert).

## Pending / Open Items
- Live Neon `m02-test` execution of migration `20261219_0004` (`upgrade` → `downgrade 0003` → `upgrade`) and 2-org RLS test with a `NOBYPASSRLS` runtime role: `NOT RUN` in this pass.
- Non-blocking warning: `StarletteDeprecationWarning` (`httpx` vs `httpx2` in `fastapi/testclient.py:1`).
- Tracked dev-only npm advisories `DEP-001`–`DEP-003` remain open (`npm audit fix --force` NOT run); live `pg_dump`/`pg_restore` remains `NOT RUN`.
