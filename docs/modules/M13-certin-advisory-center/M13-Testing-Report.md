# M13 — CERT-In Advisory Center Testing Report

- **Branch:** `feat/m13-certin-advisory-center`
- **Baseline:** `feb5bbc` (`feat/m12-feed-engine`)
- **Date (UTC):** `2026-12-19`

## Local QA Commands & Results

| Check | Command | Result | Exit Code |
| :--- | :--- | :--- | :--- |
| Backend Ruff Lint | `uv run --locked ruff check app alembic tests` | `All checks passed!` | `0` |
| Backend Ruff Format | `uv run --locked ruff format --check app alembic tests` | `89 files already formatted` | `0` |
| Backend Unit Tests | `uv run --locked pytest -v -m "not postgres_integration"` | `115 passed, 1 deselected, 1 warning` (`7.81s`) | `0` |
| Alembic `0008` Offline Up/Down | `alembic upgrade 20261219_0007:20261219_0008 --sql` & downgrade | Clean DDL, partial unique indexes, `FORCE RLS`, `4` policies | `0` |
| Frontend Typecheck | `npm run typecheck` | Clean (`tsc --noEmit`) | `0` |
| Frontend ESLint | `npm run lint` | Clean (`eslint src tests`) | `0` |
| Frontend Vitest | `npm run test` | `12 passed (12)` files, `41 passed (41)` tests (`8.82s`) | `0` |
| Frontend Prod Build | `npm run build` | `dist/assets/index-CdUy_uj7.js` (`327.64 kB`), `1.61s` | `0` |

## Live Neon `m02-test` Verification (`20261219_0007 ↔ 20261219_0008`)
- **Env Safety:** `backend/.env.neon-test` git-ignored (`.gitignore:3:.env.*`), mode `600`, `postgresql+psycopg`, direct non-pooled host, DB `neondb`. *(Zero credentials or unique endpoint hostname recorded.)*
- **DB Identity:** `db=neondb`, `user=neondb_owner`, `PostgreSQL 18.7 (fc890652)`.
- **Alembic Round-Trip:** `20261219_0007` → `upgrade head` (`0008`) → `downgrade 20261219_0007` → `upgrade head` (`20261219_0008 (head)`), all `EXIT=0`.
- **RLS Flags (`pg_class`):** `('certin_advisories', True, True)`.
- **Policies (`pg_policies`):** `certin_advisories_delete`, `certin_advisories_insert`, `certin_advisories_read`, `certin_advisories_update`.
- **Check Constraints (`7`):** `ck_certin_advisories_advisory_id_not_blank`, `ck_certin_advisories_advisory_type_valid`, `ck_certin_advisories_epistemic_label_valid`, `ck_certin_advisories_original_url_not_blank`, `ck_certin_advisories_severity_valid`, `ck_certin_advisories_title_not_blank`, `ck_certin_advisories_triage_status_valid`.
- **Indexes (`8`):** `ix_certin_advisories_advisory_type`, `ix_certin_advisories_organization_id`, `ix_certin_advisories_published_at`, `ix_certin_advisories_severity`, `ix_certin_advisories_triage_status`, `pk_certin_advisories`, `uq_certin_advisories_org_id`, `uq_certin_advisories_shared_id`.

## M13-Specific Coverage & Bug Caught
- **Parser Bug Caught & Fixed During Testing:** `_ADVISORY_ID_RE` originally required `3–6` sequence digits, missing `"civn 2026 12"`. Fixed to `\d{1,6}` so 1–6 digit sequence numbers normalize cleanly to `CIVN-2026-0012`.
- **Backend (`backend/tests/test_certin.py`):** CIVN/CIAD + CVE deduplication + severity + software extraction, idempotent `sync-from-items`, SSRF rejection on `169.254.169.254`, viewer `403`, missing CSRF `403`, triage update, audit events (`certin.advisory_created`, `certin.advisory_updated`, `certin.sync_completed`).
- **Frontend (`frontend/tests/CertInView.test.tsx`):** `3/3` PASS (unauthenticated prompt, severity counts + CVE/software tags + `noopener noreferrer` links + `Published: Not provided` + CSRF triage update, viewer read-only mode).
- **Updated Tests:** `test_database.py`, `test_system_schema.py` (`20261219_0008`, `8` revisions, `12` tables), `test_dashboard_and_settings.py`, and `DashboardView.test.tsx`.

## Open / Inherited Items
- `NOBYPASSRLS` runtime role & 2-org RLS query isolation test: remains **`BLOCKED`** on Neon `neondb_owner`.
- Live `pg_dump`/`pg_restore`: **`NOT RUN`**.
- Dev-only npm advisories `DEP-001`–`DEP-003`: **`OPEN`** (`npm audit fix --force` NOT run).
- Non-blocking warning: `StarletteDeprecationWarning` (`httpx` vs `httpx2`).
