# THREATNEX — M26 Campaign Intelligence Testing Report

## Summary
- **Branch:** `feat/m26-campaign-intelligence` (stacked on `feat/m25-malware-intelligence` @ `76918ba`)
- **Migration Head:** `20261219_0021` (`21` revisions, `31` tables incl. `alembic_version`)
- **Overall Result:** **PASS**

## Automated QA Results

| Check | Command | Result | Exit Code |
| :--- | :--- | :--- | :--- |
| Backend Lint | `uv run --locked ruff check app alembic tests` | `All checks passed!` (zero edits needed) | `0` |
| Backend Format | `uv run --locked ruff format --check app alembic tests` | `176 files already formatted` | `0` |
| Backend Unit Suite | `uv run --locked pytest -v -m "not postgres_integration"` | **`188 passed, 1 deselected, 1 warning`** in `14.73s` | `0` |
| Offline Alembic DDL (upgrade) | `uv run --locked alembic upgrade 20261219_0020:20261219_0021 --sql` | Clean SQL, zero double-prefixed `ck_*` names | `0` |
| Offline Alembic DDL (downgrade) | `uv run --locked alembic downgrade 20261219_0021:20261219_0020 --sql` | Clean rollback SQL | `0` |
| Frontend Typecheck | `npm run typecheck` (`tsc --noEmit`) | Zero errors | `0` |
| Frontend Lint | `npm run lint` (`eslint src tests`) | Zero errors | `0` |
| Frontend Unit Suite | `npm run test` (`vitest run`) | **`25 passed (25)` files, `80 passed (80)` tests** in `18.62s` | `0` |
| Frontend Build | `npm run build` (`tsc --noEmit && vite build`) | `dist/assets/index-BNt5FoKg.js` **`516.40 kB`** (`123.28 kB` gzip) in `1.84s` | `0` |

> Non-blocking warnings: (1) `StarletteDeprecationWarning: Using httpx with starlette.testclient is deprecated; install httpx2 instead.` (`fastapi/testclient.py:1`); (2) Vite chunk-size advisory (`516.40 kB > 500 kB`) — future route-based code-splitting candidate.

## New M26 Test Coverage
- **`backend/tests/test_campaigns.py` (`3` tests):**
  - CVE validation, analyst blocked from shared campaign (`403`), inverted observed window (`422`), duplicate slug (`409`), create normalization, update & audit events.
  - Link SSRF guard (`169.254.169.254` → `422`), strict no-leak org scoping for org IOC, org Threat Actor, and org Malware Family linked to a shared campaign even with `is_shared=True`, and chronological timeline ordering (dated ascending first, null `event_at` last).
  - Endpoints: viewer `403`, CVE/MITRE/search filters, `has_campaign_evidence=False` limitation notice, missing CSRF `403`, missing campaign `404`.
- **`frontend/tests/CampaignsView.test.tsx` (`3` tests):**
  - Unauthenticated sign-in prompt.
  - Renders kill-chain timeline, non-clickable defanged IOC, safe `rel="noopener noreferrer"` report link, and attaches link with `X-CSRF-Token`.
  - Viewer role hides create & attach forms.
- **Updated existing tests:** `test_database.py`, `test_system_schema.py`, `test_dashboard_and_settings.py`, `DashboardView.test.tsx`.

## Live Neon `m02-test` Verification
- **Safety Pre-check:** `git check-ignore -v backend/.env.neon-test` (`.gitignore:3:.env.*`), mode `600`, `postgresql+psycopg://`, non-pooled host, `neondb / neondb_owner` (no secrets or endpoint hostname logged).
- **Server:** `PostgreSQL 18.7 (fc890652)`
- **Round-Trip:** `20261219_0020` → `upgrade head` (`20261219_0021`) → `downgrade 20261219_0020` → `upgrade head` (`20261219_0021 (head)`) — all `EXIT=0`.
- **Live Inspection:**
  - `ALEMBIC_HEAD: [('20261219_0021',)]`
  - `TABLE_COUNT: 31`
  - `campaigns`: `RLS=(True, True)`, `4` hybrid policies (`read`/`insert`/`update`/`delete`), `8` `ck_*`, `3` `ix_*`, `2` partial unique slug indexes (`uq_campaigns_org_slug`, `uq_campaigns_shared_slug`).
  - `campaign_links`: `RLS=(True, True)`, `4` hybrid policies (`read`/`insert`/`update`/`delete`), `7` `ck_*`, `6` `ix_*`.

## Inherited Open Items
- `NOBYPASSRLS` runtime role & 2-org RLS query isolation probe: **`BLOCKED`** on Neon `neondb_owner` (`rolbypassrls=True`).
- Live `pg_dump` / `pg_restore`: **`NOT RUN`** (local PG client binaries absent).
- Dev-only npm audit findings `DEP-001`–`DEP-003` (`@vitest/mocker`, `vitest`, `tinypool`): **`OPEN`** (`npm audit fix --force` not run).
