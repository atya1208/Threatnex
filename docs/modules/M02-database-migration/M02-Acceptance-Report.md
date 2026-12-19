# THREATNEX M02 — Acceptance Report (`M02-Acceptance-Report.md`)

| Field | Value |
| :--- | :--- |
| **Module** | **M02 — Database & Migration System** (`v0.2.2`) |
| **Branch / Baseline** | `feat/m02-lockfile-verification` @ `a3ed3ef` *(with Task B updates uncommitted pending review)* |
| **Report Date (UTC)** | `2026-12-19` |
| **Overall Verdict** | **`IN PROGRESS — NOT COMPLETE`** *(all offline deliverables PASS; mandatory live PostgreSQL gates remain PENDING/BLOCKED)* |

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
| 10 | Live PostgreSQL Alembic round-trip (`upgrade head → downgrade base → upgrade head`) | **BLOCKED** | Local router DNS returns `REFUSED` for Neon `*.aws.neon.tech`; native PostgreSQL `18` not installed |
| 11 | Live PostgreSQL integration test (`pytest -m postgres_integration`) | **FAIL (BLOCKED)** | Prior live attempt `PYTEST_PG_EXIT=1` due to DNS `REFUSED` (`unavailable`) |
| 12 | Live `pg_dump` / `pg_restore` backup/restore execution test | **NOT RUN** | Requires real PostgreSQL client/server environment |
| 13 | Dependency security triage (`DEP-001`–`DEP-003`) | **OPEN (Dev-only)** | `@vitest/mocker` (moderate), `vitest` (critical via deps), `tinypool` (critical); breaking fix `vitest@5.1.2` deferred (`--force` NOT run) |
| 14 | Merge into `main` & owner sign-off | **PENDING** | `main` untouched at `7975d7a`; Task B changes uncommitted pending review |

---

## 2. Sign-Off Decision
M02 **cannot** be marked `COMPLETE`, merged to `main`, or used as a release ZIP baseline until criteria **#10, #11, #12** pass against a real isolated PostgreSQL database and **#13** receives an explicit owner disposition. M03 must remain **not started**.
