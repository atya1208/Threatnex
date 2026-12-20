# P1 — Visual Foundation: Testing Report

- **Date (UTC):** `2026-12-19`
- **Branch:** `feat/p1-visual-foundation-snow`
- **Baseline:** `feat/m27-vulnerability-intelligence` @ `8231d6e` (`main` untouched at `7975d7a`)

## 1. Local QA Gates

| Gate | Command | Result | Exit Code |
| :--- | :--- | :--- | :--- |
| Backend Ruff Lint | `uv run --locked ruff check app alembic tests` | `All checks passed!` | `0` |
| Backend Ruff Format | `uv run --locked ruff format --check app alembic tests` | `183 files already formatted` | `0` |
| Backend Pytest (unit) | `uv run --locked pytest -v -m "not postgres_integration"` | **`192 passed, 1 deselected, 1 warning`** (`StarletteDeprecationWarning`) | `0` |
| Offline Alembic DDL | `upgrade 20261219_0022:20261219_0023 --sql` & downgrade | Clean `ALTER TABLE` + `ck_user_settings_bg_effect_valid` / `ck_user_settings_motion_valid` (zero double-prefix) | `0` |
| Frontend Typecheck | `npm run typecheck` (`tsc --noEmit`) | PASS | `0` |
| Frontend ESLint | `npm run lint` (`eslint src tests`) | PASS | `0` |
| Frontend Vitest | `npm run test` (`vitest run`) | **`28/28` files, `88/88` tests passed** (incl. `SnowCanvas` `3/3`, `CommandPalette` `2/2`, `SettingsView` `3/3`) | `0` |
| Frontend Production Build | `npm run build` (`tsc --noEmit && vite build`) | PASS in `2.04s`; **zero `>500 kB` chunk warnings** | `0` |

### Vite Production Chunk Sizes
- `dist/index.html`: `0.78 kB` (`gzip: 0.44 kB`)
- `dist/assets/index-C7i1Gz9y.css`: `23.54 kB` (`gzip: 4.92 kB`)
- `dist/assets/SettingsView-B0N7W86G.js`: `6.35 kB` (`gzip: 2.28 kB`)
- `dist/assets/AuditLogView-BWtJWAjt.js`: `6.92 kB` (`gzip: 2.41 kB`)
- `dist/assets/UsersManagementView-8xguACK8.js`: `8.71 kB` (`gzip: 2.97 kB`)
- `dist/assets/SchemaInspectorPanel-ByFLcE6z.js`: `8.82 kB` (`gzip: 2.49 kB`)
- `dist/assets/DashboardView-CDLK73XH.js`: `10.77 kB` (`gzip: 2.38 kB`)
- `dist/assets/WorkspaceView-Dq2YIzj5.js`: `12.69 kB` (`gzip: 3.06 kB`)
- `dist/assets/index-BzKyzVCg.js`: `43.82 kB` (`gzip: 12.59 kB`) — down from `75.25 kB` (`-42%`) via `React.lazy`
- `dist/assets/phase3-iocs-Bau-TZUs.js`: `64.65 kB` (`gzip: 12.50 kB`)
- `dist/assets/phase3-intel-BX-DdR9M.js`: `81.07 kB` (`gzip: 11.58 kB`)
- `dist/assets/phase2-feeds-DkJSQSDu.js`: `95.08 kB` (`gzip: 16.74 kB`)
- `dist/assets/react-vendor-CI6SGl1L.js`: `223.08 kB` (`gzip: 69.10 kB`)

## 2. Live Neon PostgreSQL 18.7 (`m02-test`) Verification

- **Env safety:** `backend/.env.neon-test` git-ignored (`.gitignore:3:.env.*`), mode `600`, `postgresql+psycopg://`, non-pooled host, `db=neondb`, `user=neondb_owner` (zero secrets printed).
- **Round-trip:** `upgrade head` (`0022 → 0023`) → `downgrade 20261219_0022` → `upgrade head` (`20261219_0023 (head)`) — **`EXIT=0`**.
- **Catalog inspection:**
  - `TABLE_COUNT: 33` (zero new tables)
  - `NEW_COLS`: `background_effect` (`character varying`, `NOT NULL`, default `'none'`), `reduced_motion_override` (`character varying`, `NOT NULL`, default `'system'`)
  - `user_settings_RLS`: `(True, True)`
  - `user_settings_POLICIES`: `[('user_settings_tenant_isolation', 'ALL')]`
  - `user_settings_CHECKS`: `['ck_user_settings_bg_effect_valid', 'ck_user_settings_density_valid', 'ck_user_settings_motion_valid', 'ck_user_settings_theme_valid']`

## 3. Visual Screenshots Status
- **`Screenshots: NOT RUN — manual local browser review pending`** (`playwright` is not installed in this environment; `/usr/bin/google-chrome` is present on disk, and zero fabricated screenshots were created).

## 4. Inherited Open Risks / Items
1. `NOBYPASSRLS` runtime DB role & 2-org RLS query isolation probe: **`BLOCKED`** on Neon `neondb_owner` (`rolbypassrls=True`).
2. Live `pg_dump` / `pg_restore`: **`NOT RUN`** (local PG client binaries absent).
3. Dev-only `npm audit` findings `DEP-001`–`DEP-003` (`@vitest/mocker`, `vitest`, `tinypool`): **`OPEN`** (no `npm audit fix --force`).
4. Non-blocking `StarletteDeprecationWarning` (`httpx` vs `httpx2` in `fastapi/testclient.py:1`).
