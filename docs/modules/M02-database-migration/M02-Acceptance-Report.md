# THREATNEX M02 — Acceptance Report (`M02-Acceptance-Report.md`)

| Field | Value |
| :--- | :--- |
| **Module** | **M02 — Database & Migration System** (`v0.2.2`) |
| **Branch / Baseline** | `feat/m02-lockfile-verification` @ `62f92b4` *(with live Neon verification doc updates uncommitted pending review)* |
| **Report Date (UTC)** | `2026-12-19` |
| **Overall Verdict** | **`IN PROGRESS — LIVE PG GATE PASS; AWAITING OWNER SIGN-OFF`** *(live `pg_dump`/`pg_restore` not run locally & `DEP-001`–`DEP-003` open)* |

---

## 1. Acceptance Criteria Matrix

| # | Criterion | Status | Evidence |
| :-: | :--- | :---: | :--- |
| 1 | Genuine reproducible lockfiles (`backend/uv.lock`, `frontend/package-lock.json`) | **PASS** | `uv sync --locked --dev` & `npm ci` verified (`EXIT=0`, SHA-256/SHA-512 hashes present) |
| 2 | Backend static lint & formatting (`ruff check`, `ruff format --check`) | **PASS** | `All checks passed!`, `27 files already formatted` (`EXIT=0`) |
| 3 | Backend unit tests (`pytest`) incl. credential-leakage regressions | **PASS** | **`44 passed, 1 skipped, 1 warning in 1.39s`** (`EXIT=0`); 17 invalid-URL tests + `/system/schema` leak test PASS |
| 4 | Schema & Migration parity (`Base.metadata` ↔ Alembic `20261217_0001`) | **PASS** | Fixed double-prefixed `ck_*` names at `3b4a53c`; `alembic.ini` `path_separator` warning cleared at `a3ed3ef`; offline `upgrade`/`downgrade` DDL `EXIT=0` |
| 5 | Frontend typecheck, lint, unit tests & production build | **PASS** | `tsc --noEmit` (`EXIT=0`), `eslint` (`EXIT=0`), `vitest` **`9/9`** (`EXIT=0`), `vite build` (`33` modules, `EXIT=0`) |
| 6 | Read-only Schema & Migration Inspector UI + API | **PASS** | `GET /api/v1/system/schema` (`200 OK`), `SchemaInspectorPanel`, Copy Request ID, Auto-refresh (30s), Dark/Light theme toggle |
| 7 | Safe verification script (`scripts/verify-m02.sh`) | **PASS** | Safe Python env parser (no `source`), zero credential echo, `-pooler` warning, strict `--locked`, `mktemp` log; `bash -n` + 6/6 offline tests PASS |
| 8 | Backup & restore documentation | **PASS** | `M02-Backup-Restore-Guide.md` completed (custom & plain SQL, verification, security, limitations) |
| 9 | Accurate self-contained HTML preview (`THREATNEX-M02-Preview.html`) | **PASS** | Refreshed to match `a3ed3ef`; zero external URLs, zero `innerHTML`, honest simulated banner |
| 10 | Live PostgreSQL Alembic round-trip (`upgrade head → downgrade base → upgrade head`) | **PASS** | Executed on Neon `m02-test` (`PostgreSQL 18.7`, direct non-pooled host, `neondb`): all 3 steps + `alembic current` (`20261217_0001 (head)`) `EXIT=0`; exact `ck_*`/`pk_*`/`uq_*`/`fk_*` & `7` indexes verified |
| 11 | Live PostgreSQL integration test (`pytest -m postgres_integration`) | **PASS** | **`1 passed, 44 deselected, 1 warning in 2.99s`**, `EXIT=0` (`test_postgres_live_connectivity_and_schema_smoke`; only `StarletteDeprecationWarning`) |
| 12 | Live `pg_dump` / `pg_restore` backup/restore execution test | **NOT RUN** | Requires real PostgreSQL client binaries (`pg_dump`/`pg_restore`/`psql`) locally |
| 13 | Dependency security triage (`DEP-001`–`DEP-003`) | **OPEN (Dev-only)** | `@vitest/mocker` (moderate), `vitest` (critical via deps), `tinypool` (critical); breaking fix `vitest@5.1.2` deferred (`--force` NOT run) |
| 14 | Merge into `main` & owner sign-off | **PENDING** | `main` untouched at `7975d7a`; live Neon verification doc updates uncommitted pending review |

---

## 2. Sign-Off Decision
Core M02 database, migration round-trip, and live PostgreSQL integration gates (**#1–#11**) have **all passed**. M02 awaits owner disposition on **#12** (live `pg_dump`/`pg_restore` test — local client absent) and **#13** (dev-only `DEP-001`–`DEP-003`), plus approval to commit/merge into `main` before starting **M09** or **M03**.
