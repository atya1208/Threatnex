# THREATNEX M08 — Testing Report (`feat/m08-m05-audit-and-shell`)

| Field | Value |
| :--- | :--- |
| **Module** | **M08 — Activity Audit Log** |
| **Branch** | `feat/m08-m05-audit-and-shell` (from `feat/m04-rbac-rls` @ `5fe3199`) |
| **Test Date (UTC)** | `2026-12-19` |
| **Verdict** | **Unit & Frontend QA PASS** |

| # | Command | Status | Exact Output & Exit Code |
| :-: | :--- | :---: | :--- |
| 1 | `uv run --locked ruff check .` | **PASS** | `All checks passed!`, **`EXIT=0`** |
| 2 | `uv run --locked ruff format --check .` | **PASS** | `56 files already formatted`, **`EXIT=0`** |
| 3 | `uv run --locked pytest -v -m "not postgres_integration"` | **PASS** | **`89 passed, 1 deselected, 1 warning in 4.91s`**, **`EXIT=0`** (`2` new M08 tests: read-only `405` + admin RBAC `403`, filter/pagination/`400`/`422`/redaction; `StarletteDeprecationWarning` only) |
| 4 | `npm run test` (`AuditLogView.test.tsx`) | **PASS** | `3/3` passed (non-admin alert, redacted JSON + filters + pagination, empty & error states), **`EXIT=0`** |

**Security Requirement:** Production/runtime traffic and live 2-org RLS isolation assertions against `audit_logs` require a **`NOBYPASSRLS`** least-privilege database role (Neon's `neondb_owner` has `rolbypassrls=True`).
