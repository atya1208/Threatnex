# THREATNEX M03 — Testing Report (`feat/m03-authentication`)

| Field | Value |
| :--- | :--- |
| **Module** | **M03 — Authentication** |
| **Branch** | `feat/m03-authentication` (from `feat/m09-security-foundation` @ `55ceb2c`; **not pushed yet**) |
| **Test Date (UTC)** | `2026-12-19` |
| **Verdict** | **Unit, Frontend & Live Migration Round-Trip QA PASS** *(live end-to-end DB auth test & RLS arrive with M04)* |

---

## Executed Checks & Exact Results

| # | Command | Status | Exact Output & Exit Code |
| :-: | :--- | :---: | :--- |
| 1 | `uv run --locked alembic upgrade 20261217_0001:20261219_0002 --sql` | **PASS** | Clean transactional DDL (`users` auth cols + `ck_users_failed_login_non_negative`, `user_sessions`, `workspace_state`), **`EXIT=0`** |
| 2 | `uv run --locked alembic downgrade 20261219_0002:20261217_0001 --sql` | **PASS** | Clean rollback dropping `workspace_state`, `user_sessions`, indexes, constraint & 5 added columns, **`EXIT=0`** |
| 3 | Live Neon `m02-test` Alembic round-trip (`0001 → 0002 → 0001 → 0002`) | **PASS** | Verified identity (`neondb` / `neondb_owner`, direct non-pooled host): all 3 steps + `alembic current` (`20261219_0002 (head)`) **`EXIT_CODE=0`**; `TABLES=['alembic_version', 'organizations', 'user_sessions', 'users', 'workspace_state']`; clean downgrade to 6 `users` cols & clean re-upgrade to 11 `users` cols |
| 4 | `uv run --locked ruff check .` | **PASS** | Fixed 1 `I001` import order in `tests/test_auth.py`. Final: `All checks passed!`, **`EXIT=0`** |
| 5 | `uv run --locked ruff format --check .` | **PASS** | `42 files already formatted`, **`EXIT=0`** |
| 6 | `uv run --locked pytest -v -m "not postgres_integration"` | **PASS** | **`82 passed, 1 deselected, 1 warning in 4.51s`**, **`EXIT=0`** (`4` new M03 end-to-end lifecycle tests + `34` M09 + `44` M01/M02; `1` `postgres_integration` deselected; `StarletteDeprecationWarning` only) |
| 7 | `npm run typecheck` (`tsc --noEmit`) | **PASS** | Clean, **`EXIT=0`** |
| 8 | `npm run lint` (`eslint src tests`) | **PASS** | Clean, **`EXIT=0`** |
| 9 | `npm run test` (`vitest run`) | **PASS** | `Test Files 3 passed (3)`, **`Tests 13 passed (13)`** (`2.44s`), **`EXIT=0`** (`AuthPanel.test.tsx`: `4/4`, `SchemaInspectorPanel.test.tsx`: `3/3`, `SystemStatusPanel.test.tsx`: `6/6`) |
| 10 | `npm run build` (`tsc --noEmit && vite build`) | **PASS** | `35 modules transformed`, built in `1.13s` (`dist/assets/index-mx9rSFXd.js` `249.78 kB` / gzip `76.16 kB`), **`EXIT=0`** |

## Next / Pending Items
- Live end-to-end DB auth HTTP test (bootstrap/login/lockout/logout against PostgreSQL) and fail-closed PostgreSQL RLS policies (arriving with **M04**).
