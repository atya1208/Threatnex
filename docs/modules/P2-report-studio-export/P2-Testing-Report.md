# P2 — Threat Report Studio & Export Engine: Testing Report

- **Date (UTC):** `2026-12-19`
- **Branch:** `feat/p2-report-studio-export`
- **Baseline:** `feat/p1-visual-foundation-snow` @ `2e35439` (`main` untouched at `7975d7a`)
- **Installed Dependencies:** `python-docx==1.2.0`, `reportlab==5.1.3` (transitive: `pillow==13.0.0`, `lxml==6.2.1`, `charset-normalizer==3.5.3`)

## 1. Step 0 Check & Local QA Gates

- **Step 0 (`test_dashboard_and_settings.py`):** confirmed existing explicit assertions for `background_effect` (`"matrix" → 422`), `reduced_motion_override` (`"turbo" → 422`), `extra="forbid"` (`"role" → 422`), and valid audit logging.

| Gate | Command | Result | Exit Code |
| :--- | :--- | :--- | :--- |
| Backend Ruff Lint | `uv run --locked ruff check app alembic tests` | `All checks passed!` | `0` |
| Backend Ruff Format | `uv run --locked ruff format --check app alembic tests` | `193 files already formatted` | `0` |
| Backend Pytest (unit) | `uv run --locked pytest -v -m "not postgres_integration"` | **`197 passed, 1 deselected, 1 warning`** (`StarletteDeprecationWarning`) | `0` |
| Offline Alembic DDL | `upgrade 20261219_0023:20261219_0024 --sql` | **Zero double-prefixed `ck_*` names (`NONE (PASS)`)** across all 27 constraints | `0` |
| Frontend Typecheck | `npm run typecheck` (`tsc --noEmit`) | PASS | `0` |
| Frontend ESLint | `npm run lint` (`eslint src tests`) | PASS | `0` |
| Frontend Vitest | `npm run test` (`vitest run`) | **`29/29` files, `90/90` tests passed** (incl. `ReportsView` `2/2`, `DashboardView` `4/4`) | `0` |
| Frontend Production Build | `npm run build` (`tsc --noEmit && vite build`) | PASS in `2.69s`; **zero `>500 kB` warnings** | `0` |

### Vite Production Chunk Sizes
- `dist/index.html`: `0.86 kB` (`gzip: 0.45 kB`)
- `dist/assets/index-C7i1Gz9y.css`: `23.54 kB` (`gzip: 4.92 kB`)
- `dist/assets/SettingsView-CCjGSU2k.js`: `6.38 kB` (`gzip: 2.29 kB`)
- `dist/assets/AuditLogView-CV9-8E3P.js`: `6.92 kB` (`gzip: 2.41 kB`)
- `dist/assets/UsersManagementView-CydNU0Zh.js`: `8.71 kB` (`gzip: 2.97 kB`)
- `dist/assets/SchemaInspectorPanel-DA-VoRxN.js`: `8.86 kB` (`gzip: 2.50 kB`)
- `dist/assets/DashboardView-Dga4NIZ8.js`: `11.09 kB` (`gzip: 2.41 kB`)
- `dist/assets/WorkspaceView-DpZ1Wrwr.js`: `12.69 kB` (`gzip: 3.06 kB`)
- `dist/assets/p2-reports-BXt2BmXN.js`: `23.33 kB` (`gzip: 6.22 kB`)
- `dist/assets/index-Cudj96TL.js`: `43.20 kB` (`gzip: 12.49 kB`)
- `dist/assets/phase3-iocs-RcajBMk8.js`: `64.87 kB` (`gzip: 12.54 kB`)
- `dist/assets/phase3-intel-Cx4-LXVs.js`: `82.15 kB` (`gzip: 11.72 kB`)
- `dist/assets/phase2-feeds-CsVC8fu2.js`: `95.30 kB` (`gzip: 16.86 kB`)
- `dist/assets/react-vendor-CI6SGl1L.js`: `223.08 kB` (`gzip: 69.10 kB`)

## 2. Live Neon PostgreSQL 18.7 (`m02-test`) Verification

- **Env safety:** `backend/.env.neon-test` git-ignored (`.gitignore:3:.env.*`), mode `600`, `postgresql+psycopg://`, non-pooled host, `db=neondb`, `user=neondb_owner` (zero secrets printed).
- **Round-trip:** `upgrade head` (`0023 → 0024`) → `downgrade 20261219_0023` → `upgrade head` (`20261219_0024 (head)`) — **`EXIT=0`**.
- **Catalog inspection:**
  - `TABLE_COUNT: 37` (incl. `alembic_version`)
  - `threat_reports`: `RLS=(True, True)`, policy `threat_reports_tenant_isolation (ALL)`, `10` checks, `4` indexes
  - `report_evidence_links`: `RLS=(True, True)`, policy `report_evidence_links_tenant_isolation (ALL)`, `7` checks, `2` indexes
  - `report_versions`: `RLS=(True, True)`, policy `report_versions_tenant_isolation (ALL)`, `3` checks, `1` unique index
  - `report_export_jobs`: `RLS=(True, True)`, policy `report_export_jobs_tenant_isolation (ALL)`, `7` checks, `1` index

## 3. Inherited Open Risks / Items
1. `NOBYPASSRLS` runtime DB role & 2-org RLS query isolation probe: **`BLOCKED`** on Neon `neondb_owner` (`rolbypassrls=True`).
2. Live `pg_dump` / `pg_restore`: **`NOT RUN`** (local PG client binaries absent).
3. Dev-only `npm audit` findings `DEP-001`–`DEP-003` (`@vitest/mocker`, `vitest`, `tinypool`): **`OPEN`** (no `npm audit fix --force`).
4. Non-blocking `StarletteDeprecationWarning` (`httpx` vs `httpx2` in `fastapi/testclient.py:1`).
5. P1 manual browser screenshot review: running in parallel / pending owner review.
