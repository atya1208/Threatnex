# M14 — Global Intelligence Feed Testing Report

- **Branch:** `feat/m14-global-intelligence-feed`
- **Baseline:** `fe5ff9c` (`feat/m13-certin-advisory-center`)
- **Date (UTC):** `2026-12-19`

## Local QA Commands & Results

| Check | Command | Result | Exit Code |
| :--- | :--- | :--- | :--- |
| Backend Ruff Lint | `uv run --locked ruff check app alembic tests` | `All checks passed!` | `0` |
| Backend Ruff Format | `uv run --locked ruff format --check app alembic tests` | `96 files already formatted` | `0` |
| Backend Unit Tests | `uv run --locked pytest -v -m "not postgres_integration"` | `119 passed, 1 deselected, 1 warning` (`8.31s`) | `0` |
| Alembic `0009` Offline Up/Down | `alembic upgrade 20261219_0008:20261219_0009 --sql` & downgrade | Clean DDL after fixing double-prefixed constraint names | `0` |
| Frontend Typecheck | `npm run typecheck` | Clean (`tsc --noEmit`) | `0` |
| Frontend ESLint | `npm run lint` | Clean (`eslint src tests`) | `0` |
| Frontend Vitest | `npm run test` | `13 passed (13)` files, `44 passed (44)` tests (`9.56s`) | `0` |
| Frontend Prod Build | `npm run build` | `dist/assets/index-D0w6x5Dp.js` (`339.27 kB`), `1.66s` | `0` |

## Live Neon `m02-test` Verification (`20261219_0008 ↔ 20261219_0009`)
- **Env Safety:** `backend/.env.neon-test` git-ignored (`.gitignore:3:.env.*`), mode `600`, `postgresql+psycopg`, direct non-pooled host, DB `neondb`. *(Zero credentials or unique endpoint hostname recorded.)*
- **DB Identity:** `db=neondb`, `user=neondb_owner`, `PostgreSQL 18.7 (fc890652)`.
- **Alembic Round-Trip:** `20261219_0008` → `upgrade head` (`0009`) → `downgrade 20261219_0008` → `upgrade head` (`20261219_0009 (head)`), all `EXIT=0`.
- **New Columns (`6`):** `category`, `cve_ids`, `region`, `severity_hint`, `threat_type`, `triage_status`.
- **RLS Flags (`pg_class`):** `('intelligence_items', True, True)` *(preserved untouched)*.
- **Check Constraints (`10`):** all existing + `5` new `ck_intelligence_items_*` (zero double prefixes).
- **Indexes (`11`):** all existing + `5` new metadata indexes (`region`, `category`, `threat_type`, `severity_hint`, `triage_status`).

## Defect Caught & Fixed During Verification
- Offline Alembic SQL caught double-prefixed constraint names (`ck_intelligence_items_ck_intelligence_items_*`) because `op.create_check_constraint` and `op.drop_constraint` both apply `NAMING_CONVENTION`. Fixed both `upgrade()` and `downgrade()` in `20261219_0009_global_feed_metadata.py` to use short base names before running live on Neon.

## M14-Specific Test Coverage
- **Backend (`backend/tests/test_global_feed.py`):** deterministic classifier (`ransomware`, `apt`, `vulnerability`, `phishing`, `general`, CVE normalization/dedup), staleness (`2 * poll_interval_minutes`) & international filter, M12 ingestion hook (`MockTransport`, zero live internet calls), viewer `403`, CSRF `403`, analyst blocked from triaging shared items (`403`), and `global_feed.item_triaged` audit event.
- **Frontend (`frontend/tests/GlobalFeedView.test.tsx`):** `3/3` PASS (unauthenticated prompt, freshness strip + safe `noopener noreferrer` links + Admiralty tier + CVE chips + `Published: Not provided` + CSRF triage, viewer read-only mode).
- **Updated Tests:** `test_database.py`, `test_system_schema.py` (`20261219_0009`, `9` revisions), `test_dashboard_and_settings.py`, and `DashboardView.test.tsx`.

## Open / Inherited Items
- `NOBYPASSRLS` runtime role & 2-org RLS query isolation test: remains **`BLOCKED`** on Neon `neondb_owner`.
- Live `pg_dump`/`pg_restore`: **`NOT RUN`**.
- Dev-only npm advisories `DEP-001`–`DEP-003`: **`OPEN`** (`npm audit fix --force` NOT run).
- Non-blocking warning: `StarletteDeprecationWarning` (`httpx` vs `httpx2`).
