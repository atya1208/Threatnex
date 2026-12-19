# THREATNEX — Roadmap Status (`docs/ROADMAP-STATUS.md`)

| Field | Value |
| :--- | :--- |
| **Project** | THREATNEX — AI-Powered Cyber Threat Intelligence Analyst Workbench |
| **Tagline** | Investigate. Correlate. Hunt. Understand. |
| **Repository** | `https://github.com/atya1208/Threatnex.git` |
| **Active Verification Branch** | `feat/m02-lockfile-verification` (branched from `main` at `7975d7a`; `main` untouched) |
| **Checkout Version Baseline** | `0.2.2` (`backend/pyproject.toml` and `frontend/package.json`) |
| **Last Updated (UTC)** | `2026-12-18` |
| **First Incomplete Module** | **M08 — Activity Audit Log** / **M05 — Application Shell & Navigation** *(M04 RBAC + RLS implemented, unit/frontend QA **PASS** & live Neon `20261219_0003` round-trip **PASS** on `feat/m04-rbac-rls`; runtime `NOBYPASSRLS` role noted)* |
| **Archive Reconciliation Note** | Live Git (`feat/m02-lockfile-verification` @ `62f92b4`) is the authoritative baseline. Earlier standalone references to `THREATNEX-v0.7.1-M04-COMPLETE.zip` (`145` files), `v0.6.0`, `v0.6.1`, and `v0.7.0-preverify` are **not present on disk** and cannot be verified. |

> **Governance Rule:** No module is marked `COMPLETE` until all mandatory runtime, test, database, build, and security gates have passed with real execution evidence.

---

## Phase 1 — Core Foundation (M01–M10)

| ID & Name | Status in This Repo | Backend | Frontend | Database | Security | Tests / QA | Docs | Preview | Remaining Blockers |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **M01 — Project Foundation** | **Implemented — Base Checks Passing** | Present (`main.py`, `core/`, `health.py`) | Present (`main.tsx`, `base.css`, `apiClient.ts`) | N/A | Loopback bind, CORS allowlist, log redaction, normalized errors | Live `ruff`, `pytest`, `tsc`, `eslint`, `vitest`, `vite build` PASS | Complete (`docs/modules/M01-project-foundation/`) | `docs/modules/M01-project-foundation/07-preview.html` | Pending merge of `feat/m02-lockfile-verification` to `main` (`7975d7a`) |
| **M02 — Database & Migration System** | **COMPLETE (Verified on Neon `m02-test`)** | Present (`database.py`, `db/`, `alembic/`, `health.py`, `system.py`); Ruff PASS | Present (`SystemStatusPanel.tsx`, `SchemaInspectorPanel.tsx`, theme toggle); `tsc`, `eslint`, `vitest` (`9/9`), `vite build` PASS | **Live Neon PG 18.7 (`m02-test`) PASS:** `upgrade head` → `downgrade base` → `upgrade head` (`20261217_0001 (head)`), exact `ck_*`/`pk_*`/`uq_*`/`fk_*` & `7` indexes verified | Credential masking & 17 invalid-URL tests + `/system/schema` leak test PASS; `verify-m02.sh` hardened (6/6 offline tests PASS); `3` dev-only `npm audit` risks open (`DEP-001`–`DEP-003`) | `uv.lock` + `uv sync --locked --dev` PASS; `package-lock.json` + `npm ci` PASS; `ruff` PASS; `pytest` **`44 passed`** unit + **`1 passed`** live `postgres_integration` (`EXIT=0`); `vitest` **`9/9`**; `vite build` PASS; **live `pg_dump`/`pg_restore` `NOT RUN`** | Complete (Testing/ChangeLog/Acceptance/Hinglish/Backup-Restore updated) | `THREATNEX-M02-Preview.html` (refreshed & safe-DOM verified) | Follow-ups only: live `pg_dump`/`pg_restore` (`NOT RUN`, local client absent), `DEP-001`–`DEP-003` (`OPEN`, dev-only), PR merge to `main` when approved |
| **M09 — Security Foundation** | **COMPLETE (Unit QA PASS)** | `app/modules/security/` (`ssrf.py`, `headers.py`, `rate_limit.py`, `crypto.py`, `log_safety.py`); `SecurityHeadersMiddleware` in `main.py` | N/A (cross-cutting; API headers active) | N/A (RLS helpers arrive w/ M04) | SSRF DNS/IP/redirect guard, HSTS (`prod`), CSP, Argon2id (`64 MiB`), CSRF constant-time, bounded rate limiter, secret-safe log audit | `ruff check`/`format` PASS; `pytest -m "not postgres_integration"` **`78 passed, 1 deselected`** (`34` new M09 tests) | Complete (`docs/modules/M09-security-foundation/`) | N/A (cross-cutting) | Pending merge to `main` when approved |
| **M03 — Authentication** | **COMPLETE (Unit, Frontend & Live `0002` Migration PASS)** | `app/modules/auth/` (`schemas`, `repository`, `service`, `dependencies`, `router`); `/api/v1/auth/*` | `AuthPanel.tsx` + credentialed `authApi.ts` integrated in `App.tsx` | **Live Neon PG 18.7 (`m02-test`) PASS:** `0001 → 0002 → 0001 → 0002` (`20261219_0002 (head)`) | Argon2id (`64 MiB`), HttpOnly cookie, SHA-256 session/CSRF hashes, lockout (`423`), rate limit (`429`), dummy verify, one-time bootstrap (`409`) | `ruff` PASS; `pytest` **`82 passed, 1 deselected`**; `tsc`/`eslint`/`vitest` **`13/13`**/`vite build` PASS | Complete (`docs/modules/M03-user-authentication/`) | N/A | RLS & live multi-org E2E follow in M04; PR merge to `main` when approved |
| **M04 — User & Role Management** | **COMPLETE (Unit, Frontend & Live `0003` RLS Migration PASS)** | `app/modules/users/` (`rbac`, `audit`, `schemas`, `service`, `router`); `/api/v1/users/*`; `db/rls.py` | `UsersManagementView.tsx` (confirm dialog, no `innerHTML`, no token storage) wired in `App.tsx` | **Live Neon PG 18.7 (`m02-test`) PASS:** `0002 → 0003 → 0002 → 0003` (`20261219_0003 (head)`), `ENABLE`+`FORCE RLS` & 5 policies verified | Fail-closed RBAC, `FOR UPDATE` last-admin lock (`409`), instant session revocation, redacted `audit_logs`, narrow `FOR SELECT` auth lookup | `ruff` PASS; `pytest` **`87 passed, 1 deselected`**; `tsc`/`eslint`/`vitest` **`16/16`**/`vite build` PASS | Complete (`docs/modules/M04-user-role-management/`) | `M04-preview.html` (workspace ref) | Operational note: provision `NOBYPASSRLS` runtime role (Neon `neondb_owner` has `rolbypassrls=True`); PR merge to `main` when approved |
| **M05–M08, M10** | **Not Started (M08/M05 Next)** | `audit_logs` table ready for M08 | Not started here | `audit_logs` migrated w/ RLS | Planned | `NOT RUN` | Not started here | None here | Sequential after M04 review |

---

## Dependency Risk Register Reference
See [M02-Testing-Report.md](modules/M02-database-migration/M02-Testing-Report.md) (`Section 2.2`) for open dev-only npm advisories `DEP-001` (`@vitest/mocker`), `DEP-002` (`vitest`), and `DEP-003` (`tinypool`). `npm audit fix --force` was **not** run; `0` newly discovered vulnerabilities during Task 2.
