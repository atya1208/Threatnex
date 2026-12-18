# THREATNEX M02 (`v0.2.2`) — Testing & Quality Gate Report

> **Historical Disclosure (Section 1 Only):** The original `v0.2.2` archive checks in Section 1 were executed inside an offline Linux sandbox containing Python `3.10.16` (with `pydantic 2.14.4` / `pydantic_core 2.50.5`) and `/usr/bin/python3.11` (`3.11.2`, stdlib only), without internet egress, `uv`, `node`/`npm`, `pytest`, `ruff`, or PostgreSQL. Section 2 documents live Task 1 verification executed on `2026-12-18` inside the Git checkout (`THREATNEX-Codespaces-Bootstrap-v0.2.2/threatnex`). Zero test results or lockfiles have been fabricated.

## 1. Checks Actually Executed in Development Sandbox

| # | Verification Check | Status | Actual Evidence |
| :-: | :--- | :---: | :--- |
| 1 | Credential-leakage regression suite (`backend/app/core/config.py` + real Pydantic `2.14.4`) | **PASS** | Tested all 17 invalid `DATABASE_URL` cases (missing host, invalid/out-of-range ports, missing/extra-segment DB name, wrong scheme, malformed IPv6, unencoded `@`, whitespace, fragment, empty username) + `model_validate` across `str(exc)`, `repr(exc)`, `exc.errors()`, `exc.errors(include_input=True)`, and `exc.json()` — **0 credential leaks**; valid IPv4/IPv6/query URLs accepted and masked (`***:***`) |
| 2 | Structured log & URI credential redaction (`backend/app/core/logging.py` on Python `3.11.2`) | **PASS** | Executed `redact_sensitive()` and `JsonLogFormatter.format()` under `/usr/bin/python3.11` (`datetime.UTC` verified) — **0 leaks** of username or password |
| 3 | Python AST & bytecode compilation (`ast.parse` + `py_compile`) | **PASS** | All `25` `.py` files parsed and compiled cleanly under Python `3.11.2` |
| 4 | Static Ruff-rule audit (`E`, `F`, `I001`, `UP017`, `B904`, line length `<=100`, trailing whitespace) | **PASS** | Found and fixed 3 real Ruff defects (`UP017` in `health.py` & `logging.py`; `I001` in `app/db/__init__.py`); re-audit reported **0 issues** |
| 5 | Model ↔ Initial Alembic migration static alignment check | **PASS** | Verified `organizations` and `users` columns, `gen_random_uuid()`, check constraints, FK, indexes, `upgrade()`, and `downgrade()` match; verified zero fake password columns |
| 6 | JSON & `alembic.ini` config check | **PASS** | `package.json`, `tsconfig.json`, and `alembic.ini` (confirmed blank `sqlalchemy.url`) parsed cleanly |
| 7 | ZIP integrity, M01 preservation & hygiene check | **PASS** | `zipfile.testzip()` passed on `THREATNEX-M02-v0.2.2.zip` (`72` entries); `0` M01 files modified/removed; zero `.env`, `.venv`, `node_modules`, `__pycache__`, or build caches |
| 8 | Standalone HTML preview self-containment check | **PASS** | Verified `THREATNEX-M02-Preview.html` contains zero external CDN `<script>`/`<link>` dependencies |

## 2. M02 Task 1 Executed on Feature Branch (`feat/m02-lockfile-verification`, 2026-12-18)

Executed inside `THREATNEX-Codespaces-Bootstrap-v0.2.2/threatnex` (branched from `main` at `7975d7a`, `main` unchanged).
Toolchain observed: `uv 0.13.17`, `Python 3.14.4`, `Node.js v22.22.1`, `npm 9.2.0`.

| # | Required Quality Gate Check | Status | Actual Evidence |
| :-: | :--- | :---: | :--- |
| 9a | Genuine `backend/uv.lock` (`uv lock`) | **PASS** | `Resolved 34 packages in 1.47s`; generated `backend/uv.lock` (`128K`, `737` lines, SHA-256 `bb5d7422fa1fa86c268c4d4b3ae76fc7b746ba6251edc1d39c84b4da4daaa872`, lockfile `version = 1`, `revision = 5`, `requires-python = ">=3.12"`, `34` `[[package]]` entries, `385` pinned `sha256:` PyPI artifact hashes) |
| 9b | Locked backend sync (`uv sync --locked --dev`) | **PASS** | Initial run created `.venv` (CPython `3.14.4`) and installed `31` packages (`fastapi 0.168.3`, `uvicorn 0.58.0`, `pydantic 2.14.4`, `pydantic-settings 2.16.4`, `sqlalchemy 2.1.10`, `alembic 1.20.1`, `psycopg[binary] 3.3.10`, `pytest 9.2.0`, `httpx 0.29.0`, `ruff 0.17.8`). Re-verification: `Resolved 34 packages in 1ms`, `Checked 31 packages in 0.77ms`, `EXIT_CODE=0` |
| 12a | Genuine `frontend/package-lock.json` (`npm install --package-lock-only`) | **PASS** | `up to date, audited 313 packages in 30s`; generated `frontend/package-lock.json` (`144K`, `4136` lines, SHA-256 `1c8e22cac613fd4cea94f21f52274d56467d97ec8b1662ee325279907744c176`, `lockfileVersion: 3`, `313` total entries: `1` root + `312/312` dependency entries with `sha512-` integrity hashes & `registry.npmjs.org` URLs) |
| 12b | Clean locked frontend install (`npm ci`) | **PASS** | Initial run: `added 262 packages, and audited 263 packages in 7s` (`EXIT_CODE=0`). Re-verification (wiping & reinstalling from lockfile): `added 262 packages, and audited 263 packages in 3s`, `EXIT_CODE=0` |
| 12c | Frontend deprecation warnings & `uv` warnings | **WARNINGS** | Deprecations: `whatwg-encoding@3.1.1` (use `@exodus/bytes`), `eslint@9.39.5` (no longer supported). `uv` emitted **zero warnings**. Environment note: `pyproject.toml` specifies `requires-python = ">=3.12"`; local interpreter is CPython `3.14.4`. Security advisories from `npm audit` are tracked once in the Risk Register below (`Section 2.2`). |

### 2.1 Version Baseline & Git Commit Reconciliation
- **Version Label Reconciliation:** This Git checkout (`THREATNEX-Codespaces-Bootstrap-v0.2.2/threatnex`, `80` files at `7975d7a`) declares **`version = "0.2.2"`** in both `backend/pyproject.toml` and `frontend/package.json`. The standalone workspace-root `ROADMAP-STATUS.md` cites a different archive (`THREATNEX-v0.7.1-M04-COMPLETE.zip`, `145` files) that is **not** present in this Git checkout. Application versions were **not** changed arbitrarily.
- **Git Commit Chain (`origin`: `https://github.com/atya1208/Threatnex.git`):**
  - `7975d7a1fc8f0d6cd8d863fb92b7811b89e27692` (`origin/main`, `main`) — `Add THREATNEX M02 Bootstrap` (untouched baseline)
  - `955fee5` — `chore(m02): add verified uv.lock and package-lock.json` (contains both lockfile blobs: `backend/uv.lock` `130716` bytes, `frontend/package-lock.json` `146640` bytes)
  - `a99393a0974b14463a3e97d71623234b83b659fb` (short SHA `a99393a`, *not* `a9993a`) — `docs(m02): add Task 1 lockfile hashes and re-verification evidence`
- **Verified Exit Codes (from execution logs):**
  - `uv lock && uv sync --locked --dev` (Run 1, transcript line 28): exit code `0` (`Resolved 34 packages in 75ms`, `Installed 31 packages in 555ms`)
  - `uv sync --locked --dev` (Run 2, transcript line 56): exit code `0` (`Checked 31 packages in 0.77ms`)
  - `npm install --package-lock-only && npm ci` (Run 1, `task-28.log` / transcript line 37): exit code `0` (`added 262 packages, and audited 263 packages in 7s`)
  - `npm ci` (Run 2, transcript line 56): exit code `0` (`added 262 packages, and audited 263 packages in 3s`)

### 2.2 Dependency Security Risk Register (`npm audit`, `npm audit fix --force` NOT Run)

| Risk ID | Package / Range | Severity | Scope | Advisories | Remediation & Status |
| :--- | :--- | :---: | :---: | :--- | :--- |
| `DEP-001` | `@vitest/mocker <=4.1.11` | **Moderate** | Dev-only | `GHSA-82fw-gwwq-j7x9`, `GHSA-qxg6-89mg-rqv8` | Fix requires breaking jump to `vitest@5.1.2`. **OPEN — Deferred pending owner approval** |
| `DEP-002` | `vitest 0.0.95 - 4.1.10` | **Critical** (via deps) | Dev-only | Transitive: depends on vulnerable `@vitest/mocker` & `tinypool` | Fix requires breaking jump to `vitest@5.1.2`. **OPEN — Deferred pending owner approval** |
| `DEP-003` | `tinypool <=2.1.1` | **Critical** | Dev-only | `GHSA-5gmw-xhrv-c9v3`, `GHSA-85c8-ppgw-ccpr` | Fix requires breaking jump to `vitest@5.1.2`. **OPEN — Deferred pending owner approval** |

## 3. Remaining Quality Gate Checks (`NOT TESTED` — Deferred Past Task 1)

| # | Required Quality Gate Check | Status | Exact Reason / Next Step |
| :-: | :--- | :---: | :--- |
| 10 | Live `ruff check` & `ruff format --check` | **NOT TESTED** | Deferred until after Task 1 approval |
| 11 | Full backend `pytest` suite (`test_config`, `test_database`, `test_health`, `test_logging`, `test_middleware`) | **NOT TESTED** | Deferred until after Task 1 approval |
| 13 | Frontend `tsc --noEmit`, `eslint`, `vitest`, `vite build` | **NOT TESTED** | Deferred until after Task 1 approval (and decision on `vitest` advisory) |
| 14 | Live PostgreSQL Alembic `upgrade` / `downgrade` / `upgrade` round-trip | **NOT TESTED** | Explicitly paused pending owner approval |
| 15 | Live PostgreSQL integration test (`pytest -m postgres_integration`) | **NOT TESTED** | Explicitly paused pending owner approval |

## 4. Quality Gate Verdict
**M02 Completion Status: IN PROGRESS — Task 1 (Lockfiles & Locked Installs) PASS; Remaining Gates Pending.**
Genuine `backend/uv.lock` and `frontend/package-lock.json` are generated and verified via `uv sync --locked --dev` and `npm ci`. M02 cannot be marked complete—and no release ZIP should be built—until checks #10, #11, #13, #14, and #15 pass and the dev-dependency `npm audit` findings are triaged/resolved.
