# THREATNEX — M24 Threat Actor Intelligence Testing Report

## Summary
- **Branch:** `feat/m24-threat-actor-intelligence` (stacked on `feat/m23-reputation-risk-assessment` @ `cf86084`)
- **Migration Head:** `20261219_0019` (`19` revisions, `27` tables incl. `alembic_version`)
- **Overall Result:** **PASS**

## Automated QA Results

| Check | Command | Result | Exit Code |
| :--- | :--- | :--- | :--- |
| Backend Lint | `uv run --locked ruff check app alembic tests` | `All checks passed!` (`4` `B008` `Query` noqa added) | `0` |
| Backend Format | `uv run --locked ruff format --check app alembic tests` | `164 files already formatted` | `0` |
| Backend Unit Suite | `uv run --locked pytest -v -m "not postgres_integration"` | **`182 passed, 1 deselected, 1 warning`** in `13.09s` | `0` |
| Offline Alembic DDL (upgrade) | `uv run --locked alembic upgrade 20261219_0018:20261219_0019 --sql` | Clean SQL, zero double-prefixed `ck_*` names | `0` |
| Offline Alembic DDL (downgrade) | `uv run --locked alembic downgrade 20261219_0019:20261219_0018 --sql` | Clean rollback SQL | `0` |
| Frontend Typecheck | `npm run typecheck` (`tsc --noEmit`) | Zero errors | `0` |
| Frontend Lint | `npm run lint` (`eslint src tests`) | Zero errors | `0` |
| Frontend Unit Suite | `npm run test` (`vitest run`) | **`23 passed (23)` files, `74 passed (74)` tests** in `18.76s` | `0` |
| Frontend Build | `npm run build` (`tsc --noEmit && vite build`) | `dist/assets/index-DzRTk2wt.js` **`476.32 kB`** (`116.72 kB` gzip) in `2.24s` | `0` |

> Non-blocking warning: `StarletteDeprecationWarning: Using httpx with starlette.testclient is deprecated; install httpx2 instead.` (`fastapi/testclient.py:1`).

## New M24 Test Coverage
- **`backend/tests/test_threat_actors.py` (`4` tests):**
  - Slug normalization & MITRE ATT&CK technique validation (`T1566.001` accepted, `TA0001` rejected).
  - Analyst blocked on shared actor (`403`), duplicate slug (`409`), create normalization, update & audit events.
  - Evidence SSRF guard (`169.254.169.254` → `422`) and strict no-leak org scoping when linking an org IOC to a shared actor even with `is_shared=True`.
  - Endpoints: viewer `403`, alias/technique/region search, `has_attribution_evidence=False` limitation notice, missing CSRF `403`, missing actor `404`.
- **`frontend/tests/ThreatActorsView.test.tsx` (`3` tests):**
  - Unauthenticated sign-in prompt.
  - Displays Attribution Evidence Ledger, non-clickable defanged IOC, safe `rel="noopener noreferrer"` report link, and attaches evidence with `X-CSRF-Token`.
  - Viewer role hides create & attach forms.
- **Updated existing tests:** `test_database.py`, `test_system_schema.py`, `test_dashboard_and_settings.py`, `DashboardView.test.tsx`.

## Live Neon `m02-test` Verification
- **Safety Pre-check:** `git check-ignore -v backend/.env.neon-test` (`.gitignore:3:.env.*`), mode `600`, `postgresql+psycopg://`, non-pooled host, `neondb / neondb_owner` (no secrets or endpoint hostname logged).
- **Server:** `PostgreSQL 18.7 (fc890652)`
- **Round-Trip:** `20261219_0018` → `upgrade head` (`20261219_0019`) → `downgrade 20261219_0018` → `upgrade head` (`20261219_0019 (head)`) — all `EXIT=0`.
- **Live Inspection:**
  - `ALEMBIC_HEAD: [('20261219_0019',)]`
  - `TABLE_COUNT: 27`
  - `threat_actors`: `RLS=(True, True)`, `4` hybrid policies (`read`/`insert`/`update`/`delete`), `9` `ck_*`, `4` `ix_*`, `2` partial unique slug indexes (`uq_threat_actors_org_slug`, `uq_threat_actors_shared_slug`).
  - `threat_actor_evidence`: `RLS=(True, True)`, `4` hybrid policies (`read`/`insert`/`update`/`delete`), `6` `ck_*`, `4` `ix_*`.

## Inherited Open Items
- `NOBYPASSRLS` runtime role & 2-org RLS query isolation probe: **`BLOCKED`** on Neon `neondb_owner` (`rolbypassrls=True`).
- Live `pg_dump` / `pg_restore`: **`NOT RUN`** (local PG client binaries absent).
- Dev-only npm audit findings `DEP-001`–`DEP-003` (`@vitest/mocker`, `vitest`, `tinypool`): **`OPEN`** (`npm audit fix --force` not run).
