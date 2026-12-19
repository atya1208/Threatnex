# THREATNEX — M23 Reputation & Risk Assessment Testing Report

## Summary
- **Branch:** `feat/m23-reputation-risk-assessment` (stacked on `feat/m22-ioc-enrichment` @ `0c6f465`)
- **Migration Head:** `20261219_0018` (`18` revisions, `25` tables incl. `alembic_version`)
- **Overall Result:** **PASS**

## Automated QA Results

| Check | Command | Result | Exit Code |
| :--- | :--- | :--- | :--- |
| Backend Lint | `uv run --locked ruff check app alembic tests` | `All checks passed!` (`4` `E501` wraps fixed) | `0` |
| Backend Format | `uv run --locked ruff format --check app alembic tests` | `158 files already formatted` | `0` |
| Backend Unit Suite | `uv run --locked pytest -v -m "not postgres_integration"` | **`178 passed, 1 deselected, 1 warning`** in `12.42s` | `0` |
| Offline Alembic DDL (upgrade) | `uv run --locked alembic upgrade 20261219_0017:20261219_0018 --sql` | Clean SQL, zero double-prefixed `ck_*` names | `0` |
| Offline Alembic DDL (downgrade) | `uv run --locked alembic downgrade 20261219_0018:20261219_0017 --sql` | Clean rollback SQL | `0` |
| Frontend Typecheck | `npm run typecheck` (`tsc --noEmit`) | Zero errors | `0` |
| Frontend Lint | `npm run lint` (`eslint src tests`) | Zero errors | `0` |
| Frontend Unit Suite | `npm run test` (`vitest run`) | **`22 passed (22)` files, `71 passed (71)` tests** in `16.57s` | `0` |
| Frontend Build | `npm run build` (`tsc --noEmit && vite build`) | `dist/assets/index-BPVCi9_o.js` **`456.29 kB`** (`113.49 kB` gzip) in `2.11s` | `0` |

> Non-blocking warning: `StarletteDeprecationWarning: Using httpx with starlette.testclient is deprecated; install httpx2 instead.` (`fastapi/testclient.py:1`).

## New M23 Test Coverage
- **`backend/tests/test_risk_assessment.py` (`5` tests):**
  - Multi-signal `critical` evaluation (M21 warnings + repeated sightings + internal intel match + CERT-In advisory match + newly registered `<30d` RDAP domain + `malicious` reputation verdict), `confidence <= 90`, `complete` completeness.
  - Strict `unknown` / `risk_score=None` / `insufficient` completeness / `confidence <= 25` when only `timeout` / `unavailable` evidence exists, with explicit limitation text.
  - Explicit analyst `benign` status lowers score (`low`, `0`, `analyst_assessment`).
  - M09 static SSRF rejection on `http://169.254.169.254/latest/meta-data` and audit events `risk.reputation_recorded` / `risk.assessment_evaluated`.
  - Endpoint RBAC (`viewer` `403`), missing CSRF `403`, cross-org/missing IOC `404`, and `GET /summary`.
- **`frontend/tests/RiskAssessmentView.test.tsx` (`3` tests):**
  - Unauthenticated sign-in prompt.
  - Evaluates risk with `X-CSRF-Token`, renders `Unknown — Insufficient Evidence` + `Data Limitations & Missing Evidence`, and renders safe `rel="noopener noreferrer"` link only for `source_reference_url`.
  - Viewer role hides `Evaluate Explainable Risk` and `Save Reputation Result`.
- **Updated existing tests:** `test_database.py`, `test_system_schema.py`, `test_dashboard_and_settings.py`, `DashboardView.test.tsx`.

## Live Neon `m02-test` Verification
- **Safety Pre-check:** `git check-ignore -v backend/.env.neon-test` (`.gitignore:3:.env.*`), mode `600`, `postgresql+psycopg://`, non-pooled host, `neondb / neondb_owner` (no secrets or endpoint hostname logged).
- **Server:** `PostgreSQL 18.7 (fc890652)`
- **Round-Trip:** `20261219_0017` → `upgrade head` (`20261219_0018`) → `downgrade 20261219_0017` → `upgrade head` (`20261219_0018 (head)`) — all `EXIT=0`.
- **Live Inspection:**
  - `ALEMBIC_HEAD: [('20261219_0018',)]`
  - `TABLE_COUNT: 25`
  - `ioc_reputation_results`: `RLS=(True, True)`, policy `ioc_reputation_results_tenant_isolation` (`ALL`), `5` `ck_*` checks, `3` `ix_*` indexes.
  - `ioc_risk_assessments`: `RLS=(True, True)`, policy `ioc_risk_assessments_tenant_isolation` (`ALL`), `7` `ck_*` checks, `2` `ix_*` indexes.

## Inherited Open Items
- `NOBYPASSRLS` runtime role & 2-org RLS query isolation probe: **`BLOCKED`** on Neon `neondb_owner` (`rolbypassrls=True`).
- Live `pg_dump` / `pg_restore`: **`NOT RUN`** (local PG client binaries absent).
- Dev-only npm audit findings `DEP-001`–`DEP-003` (`@vitest/mocker`, `vitest`, `tinypool`): **`OPEN`** (`npm audit fix --force` not run).
