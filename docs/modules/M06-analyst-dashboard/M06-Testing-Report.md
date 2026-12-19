# M06 — Analyst Dashboard Testing Report

- **Branch:** `feat/m06-m10-dashboard-and-settings`
- **Baseline:** `b8ad437` (`feat/m08-m05-audit-and-shell`)
- **Date (UTC):** `2026-12-19`

## Commands & Results

| Check | Command | Result | Exit Code |
| :--- | :--- | :--- | :--- |
| Backend Ruff Lint | `uv run --locked ruff check app alembic tests` | `All checks passed!` | `0` |
| Backend Ruff Format | `uv run --locked ruff format --check app alembic tests` | `63 files already formatted` | `0` |
| Backend Unit Tests | `uv run --locked pytest -v -m "not postgres_integration"` | `95 passed, 1 deselected, 1 warning` (`5.42s`) | `0` |
| Frontend Typecheck | `npm run typecheck` | Clean (`tsc --noEmit`) | `0` |
| Frontend ESLint | `npm run lint` | Clean (`eslint src tests`) | `0` |
| Frontend Vitest | `npm run test` | `8 passed (8)` files, `27 passed (27)` tests (`6.90s`) | `0` |
| Frontend Prod Build | `npm run build` | `dist/assets/index-DDd3Hf7c.js` (`277.96 kB`), `1.41s` | `0` |

## M06-Specific Test Coverage
- **Backend (`backend/tests/test_dashboard_and_settings.py`):**
  - `test_dashboard_summary_admin_sees_kpis_and_redacted_audit`: verifies KPIs, `audit_restricted=False`, secret redaction (`[REDACTED]`), DB health, schema head `20261219_0004`, and total migrations `4`.
  - `test_dashboard_summary_non_admin_hides_audit_feed`: verifies analysts get `audit_restricted=True`, `recent_audit_events=[]`, and `audit_events_last_7d=0`.
  - `test_dashboard_summary_without_org_returns_empty_restricted`: verifies zeroed KPIs and restricted audit feed when `organization_id` is missing.
- **Frontend (`frontend/tests/DashboardView.test.tsx`):** `4/4` tests PASS (unauthenticated prompt, admin KPIs + recent events, restricted notice for analysts, HTTP `500` error alert).

## Pending / Open Items
- Live PostgreSQL execution of `20261219_0004` on Neon `m02-test` and 2-org RLS isolation check with a `NOBYPASSRLS` runtime role: `NOT RUN` in this pass.
- Non-blocking warning: `StarletteDeprecationWarning` (`httpx` vs `httpx2` in `fastapi/testclient.py:1`).
- Tracked dev-only npm advisories `DEP-001`–`DEP-003` remain open (`npm audit fix --force` NOT run); live `pg_dump`/`pg_restore` remains `NOT RUN`.
