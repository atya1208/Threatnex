# THREATNEX M04 — Testing Report (`feat/m04-rbac-rls`)

| Field | Value |
| :--- | :--- |
| **Module** | **M04 — User & Role Management + Fail-Closed PostgreSQL RLS** |
| **Branch** | `feat/m04-rbac-rls` (from `feat/m03-authentication` @ `5a8afdf`) |
| **Test Date (UTC)** | `2026-12-19` |
| **Verdict** | **Unit, Frontend & Live `0003` Migration Round-Trip PASS** *(2-org runtime RLS proof requires a `NOBYPASSRLS` app role)* |

---

## Executed Checks & Exact Results

| # | Command / Check | Status | Exact Output & Exit Code |
| :-: | :--- | :---: | :--- |
| 1 | `uv run --locked ruff check .` | **PASS** | `All checks passed!` (fixed 1 `E501` line length in `20261219_0003_rbac_and_rls.py`), **`EXIT=0`** |
| 2 | `uv run --locked ruff format --check .` | **PASS** | `51 files already formatted`, **`EXIT=0`** |
| 3 | `uv run --locked pytest -v -m "not postgres_integration"` | **PASS** | **`87 passed, 1 deselected, 1 warning in 4.73s`**, **`EXIT=0`** (`5` new M04 RBAC/RLS/last-admin/revocation/audit tests + `82` prior; `StarletteDeprecationWarning` only) |
| 4 | `npm run typecheck` (`tsc --noEmit`) | **PASS** | Clean, **`EXIT=0`** |
| 5 | `npm run lint` (`eslint src tests`) | **PASS** | Clean, **`EXIT=0`** |
| 6 | `npm run test` (`vitest run`) | **PASS** | `Test Files 4 passed (4)`, **`Tests 16 passed (16)`** (`4.55s`), **`EXIT=0`** (`UsersManagementView.test.tsx`: `3/3`, `AuthPanel`: `4/4`, `SchemaInspectorPanel`: `3/3`, `SystemStatusPanel`: `6/6`) |
| 7 | `npm run build` (`tsc --noEmit && vite build`) | **PASS** | `37 modules transformed`, built in `1.37s` (`dist/assets/index-dIJyuwYv.js` `258.58 kB` / gzip `77.88 kB`), **`EXIT=0`** |
| 8 | Live Neon `m02-test` Alembic round-trip (`0002 → 0003 → 0002 → 0003`) | **PASS** | Identity verified (`neondb` / `neondb_owner`, direct non-pooled host): all 3 steps + `alembic current` (`20261219_0003 (head)`) **`EXIT_CODE=0`** |

## Live PostgreSQL 18.7 RLS Evidence (`neondb`)
- `RLS_FLAGS`: `[('audit_logs', True, True), ('user_sessions', True, True), ('users', True, True)]` (**both `ENABLE` and `FORCE ROW LEVEL SECURITY` active**)
- `POLICIES`:
  - `audit_logs` → `audit_logs_tenant_isolation` (`ALL`)
  - `user_sessions` → `user_sessions_select_auth_lookup` (`SELECT`), `user_sessions_tenant_isolation` (`ALL`)
  - `users` → `users_select_auth_lookup` (`SELECT`), `users_tenant_isolation` (`ALL`)
- Downgrade to `20261219_0002` cleanly dropped `audit_logs`, all `5` policies, and reset `RLS_FLAGS` to `False, False`. Re-upgrade restored `20261219_0003 (head)` identically.

## Critical Operational Finding (Documented Honestly)
- `neondb_owner` reports **`rolsuper=False rolbypassrls=True`** on Neon.
- Therefore, **use `neondb_owner` only for Alembic migrations**, and configure a separate least-privilege **`NOBYPASSRLS`** runtime application role before running production multi-tenant traffic or live 2-org RLS isolation assertions.
