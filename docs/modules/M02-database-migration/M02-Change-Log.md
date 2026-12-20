# THREATNEX M02 — Change Log (`v0.1.0` → `v0.2.2` + Verification Branch)

## `feat/m02-lockfile-verification` (2026-12-19, Uncommitted) — Live Neon `m02-test` Verification Gate PASS
- **Environment & DNS:** Verified `backend/.env.neon-test` (git-ignored, mode `600`, `postgresql+psycopg://`, direct non-pooled host, DB `neondb`). DNS resolved in `397.8ms` via `2606:4700:4700::1111`.
- **Live PostgreSQL 18.7 Connectivity:** `HEALTH_STATUS=connected` (`2401.0ms` cold connect), `current_database()=neondb`, `current_user=neondb_owner`, `EXISTING_PUBLIC_TABLES=[]`.
- **Alembic Round-Trip PASS (`EXIT_CODE=0` each):** `upgrade head` (verified `alembic_version`, `organizations`, `users`, fixed single-prefix `ck_*` constraints, `pk_*`, `uq_*`, `fk_*`, PG 18 `*_not_null`, and `7` indexes) → `downgrade base` (clean removal: `['alembic_version']`, `[]`) → `upgrade head` + `alembic current` (`20261217_0001 (head)`).
- **Live Integration Test PASS:** `uv run --locked pytest -v -m postgres_integration` → `1 passed, 44 deselected, 1 warning in 2.99s` (`EXIT_CODE=0`; `StarletteDeprecationWarning` only).
- **Docs Updated (uncommitted):** `M02-Testing-Report.md`, `M02-Change-Log.md`, `M02-Acceptance-Report.md`, `docs/ROADMAP-STATUS.md`. Live `pg_dump`/`pg_restore` (`NOT RUN`) and `DEP-001`–`DEP-003` (`OPEN`, dev-only) remain tracked.

## `feat/m02-lockfile-verification` (2026-12-19, Uncommitted) — Task B: Offline M02 Completion
- **Hardened `scripts/verify-m02.sh`:** Replaced unsafe bash `source` with Python `read_env_value_safe` + `validate_postgres_url_safe` (zero credential printing, safe `&` handling, `-pooler` warning, scheme/`@` validation, `--validate-env-only` mode). Enforced `uv sync --locked --dev` / `uv run --locked`, removed silent `sudo`, replaced predictable `/tmp` smoke log with `mktemp`, and added `/api/v1/system/schema` smoke check. Verified with `bash -n` + 6 offline synthetic URL tests.
- **Added `M02-Backup-Restore-Guide.md`:** Beginner-friendly guide for `pg_dump` (`-Fc`/`-Fp`), `pg_restore`/`psql`, verification (`sha256sum`, `--list`, `alembic current`), security (`chmod 600`, encryption, `.gitignore`), and Neon branching note (live execution marked `PENDING`).
- **Refreshed `THREATNEX-M02-Preview.html`:** Self-contained safe-DOM preview (zero external URLs, zero `innerHTML`) aligned with real `a3ed3ef` UI (Status Panel, Schema & Migration Inspector, `organizations`/`users` tabs, fixed `ck_*` constraints, masked pool config, Dark/Light theme, simulated states).
- **Added `M02-Acceptance-Report.md` & Updated Docs:** Updated `M02-Testing-Report.md`, `M02-Learning-Notes-Hinglish.md`, `M02-Change-Log.md`, and `docs/ROADMAP-STATUS.md`. Re-verified Ruff (`EXIT=0`), `pytest` (`44 passed, 1 skipped`), `tsc` (`EXIT=0`), `eslint` (`EXIT=0`), `vitest` (`9/9`), `vite build` (`EXIT=0`). **M02 remains `IN PROGRESS`.**

## `feat/m02-lockfile-verification` (2026-12-19, Uncommitted) — Neon `m02-test` Scheme Fix & Live Verification Blocker
- **Local Ignored Config (`backend/.env.neon-test`, mode `600`, NOT committed):** Updated scheme prefix only (`postgresql://` → `postgresql+psycopg://`); confirmed direct host (no `-pooler`), DB `neondb`, `git check-ignore` verified.
- **Live Connectivity & Integration Test:** Failed due to local DNS returning **`REFUSED`** for the Neon `*.aws.neon.tech` endpoint hostname (`DatabaseManager.check_connection()` → `unavailable`, zero credential leak; `pytest -v -m postgres_integration` → `1 failed, 42 deselected`, `PYTEST_PG_EXIT=1`). Alembic round-trip **NOT RUN**.
- **Quality Checks Re-Verified:** `ruff check app alembic tests` (`EXIT=0`), `ruff format --check app alembic tests` (`EXIT=0`), `pytest -v` without test DB var (`42 passed, 1 skipped, 2 warnings`, `EXIT=0`).
- **Status:** `M02` remains `IN PROGRESS`; awaiting owner resolution of DNS / endpoint reachability and commit approval.

## `feat/m02-lockfile-verification` (2026-12-18) — M02 Migration Check-Constraint Naming Fix
- **Fixed Double-Prefixed Check Constraints (`backend/alembic/versions/20261217_0001_initial_foundation_schema.py`, `+3/-3` lines):** Aligned migration `CheckConstraint` names with `NAMING_CONVENTION["ck"]` and `app/db/models.py` (`name_not_blank` → `ck_organizations_name_not_blank`, `slug_normalized` → `ck_organizations_slug_normalized`, `email_normalized` → `ck_users_email_normalized`). Zero logic or architecture changes.
- **Verified:** `alembic upgrade head --sql` (`EXIT=0`), `alembic downgrade 20261217_0001:base --sql` (`EXIT=0`), ORM `CreateTable` parity check (1:1 match), `ruff check .` (`EXIT=0`), `ruff format --check .` (`EXIT=0`), `pytest -v` (`42 passed, 1 skipped, 2 warnings`, `EXIT=0`). PostgreSQL not installed; `M02` remains `IN PROGRESS`.

## `feat/m02-lockfile-verification` (2026-12-18) — M02 Task 3 Phase 1: PostgreSQL Environment Inspection (Blocked)
- **PostgreSQL Check:** Native PostgreSQL server/client binaries and `postgresql.service` are **not installed** on Ubuntu `26.04.1 LTS`; port `5432` closed; `DATABASE_URL`/`THREATNEX_TEST_DATABASE_URL` unset; `sudo` requires interactive auth. Stopped cleanly per Phase 2 rule (no install without owner approval; no Docker).
- **Package Discovery:** `postgresql` candidate is `18+290ubuntu1`; `postgresql-contrib` has `Candidate: (none)` on Ubuntu `26.04` (not required for M02 since `gen_random_uuid()` is core PG 13+).
- **Offline Alembic DDL Dry-Run:** `uv run --locked alembic upgrade head --sql` exited `0`; recorded non-blocking double-prefix check-constraint naming finding (`ck_organizations_ck_organizations_*`, `ck_users_ck_users_*`).
- **Scope Preserved:** Zero app code, migration, preview, or dependency changes; `M02` remains `IN PROGRESS`.

## `feat/m02-lockfile-verification` (2026-12-18) — M02 Task 2: Full Backend & Frontend QA
- **Ruff Lint & Format Fixes (Zero Logic Change):** Initial `ruff check .` caught `2` `I001` import-sorting issues (`alembic/env.py`, `alembic/versions/20261217_0001_initial_foundation_schema.py`), and `ruff format --check .` flagged `3` files (`alembic/env.py`, `app/core/config.py`, `app/core/errors.py`). Fixed with `ruff check --fix .` and `ruff format .`; re-verify passed (`All checks passed!`, `25 files already formatted`, `EXIT=0`).
- **Backend `pytest`:** `43` collected — unit (`-m "not postgres_integration"`): `42 passed, 1 deselected` (`EXIT=0`); integration (`-m postgres_integration`): `1 skipped, 42 deselected` (`EXIT=0`, `THREATNEX_TEST_DATABASE_URL` unset); complete suite post-Ruff: `42 passed, 1 skipped, 2 deprecation warnings` (`EXIT=0`).
- **Frontend QA:** `npx tsc --noEmit` (`EXIT=0`), `npm run lint` (`EXIT=0`), `vitest run` (`5/5` passed, `EXIT=0`), `npx vite build` (`32` modules, `dist/` built in `1.63s`, `EXIT=0`).
- **Security Audit Re-Check:** `npm audit --json` unchanged (`1` moderate, `2` critical — same `3` dev-only packages; `0` new vulnerabilities; `npm audit fix --force` NOT run).
- **Docs & Preview:** Updated `M02-Testing-Report.md`, `M02-Learning-Notes-Hinglish.md`, `M02-Change-Log.md`, and created evidence-based `docs/ROADMAP-STATUS.md`. `THREATNEX-M02-Preview.html` preserved untouched (no UI changes).

## `feat/m02-lockfile-verification` (2026-12-18) — M02 Task 1: Genuine Lockfiles & Locked Install Verification
- **Branch Baseline:** Created from `main` at `7975d7a` (`origin/main` identical: `0` ahead, `0` behind). `main` left untouched.
- **Generated `backend/uv.lock` (`128K`, `34` packages):** Executed `uv lock` and verified `uv sync --locked --dev` using `uv 0.13.17` and CPython `3.14.4` (`31` packages installed into `.venv`).
- **Generated `frontend/package-lock.json` (`144K`, `lockfileVersion: 3`, `313` entries):** Executed `npm install --package-lock-only` and verified `npm ci` using `Node.js v22.22.1` / `npm 9.2.0` (`262` packages added, exit `0`).
- **Audit Findings Recorded (Not Auto-Fixed):** `npm audit` flagged `3` dev-only vulnerabilities (`@vitest/mocker` moderate, `vitest` + `tinypool` critical) whose fix requires breaking major upgrade `vitest@5.1.2`, plus deprecation warnings (`whatwg-encoding@3.1.1`, `eslint@9.39.5`). Left `package.json` unchanged pending owner approval.
- **Docs Updated:** `M02-Testing-Report.md`, `M02-Change-Log.md`, and `M02-Learning-Notes-Hinglish.md`. No source code or previews modified; no PostgreSQL migration tests started; no release ZIP created.

---

## `v0.2.2` — Quality Gate Audit & Static Defect Fixes (Lockfiles Blocked in Offline Sandbox)
### Real Defects Found & Fixed During Code Audit
- **Ruff `UP017` Fix (`backend/app/api/v1/health.py`, `backend/app/core/logging.py`):** Replaced `datetime.timezone.utc` with Python 3.12+ `datetime.UTC` alias to match `pyproject.toml` (`target-version = "py312"`, `select = ["E", "F", "I", "UP", "B"]`).
- **Ruff `I001` Fix (`backend/app/db/__init__.py`):** Reordered imports from `Base, NAMING_CONVENTION, TimestampMixin` to `NAMING_CONVENTION, Base, TimestampMixin` (Ruff isort order-by-type puts constants before classes).
- **Alembic Cleanliness (`backend/alembic/env.py`):** Removed redundant `# noqa: F401` on `from app.db import Base`.
- **Pydantic Forward-Compatibility (`backend/app/core/config.py`):** Simplified `Settings.model_validate` override to forward `**kwargs: Any`, preserving credential sanitization across Pydantic `2.10`–`2.14+` without signature drift.
- **Frontend Safety & Test Hygiene (`frontend/src/features/system-status/SystemStatusPanel.tsx`, `frontend/tests/SystemStatusPanel.test.tsx`):** Added `isMountedRef` unmount guard for async health probes, replaced unsafe `as Exclude<...>` cast with exhaustive `getWarningMessage()` switch, and added explicit `cleanup()` in `afterEach`.
- **Documentation & Version Alignment (`0.2.2`):** Updated `README.md`, `M02-Testing-Report.md`, `M02-Learning-Notes-Hinglish.md`, `THREATNEX-M02-Preview.html`, `pyproject.toml`, `.env.example`, `package.json`, and `App.tsx`.

### Honest Blocker Recorded (Not Fabricated)
- `backend/uv.lock` and `frontend/package-lock.json` were **not** generated because the packaging sandbox lacks `uv`, `node`, `npm`, Python 3.12+, PostgreSQL, and PyPI/npm network egress.

---

## `v0.2.1` — Mandatory Security Fix (Database Credential Leakage in Validation Errors)
- Enabled `hide_input_in_errors=True` and added `sanitize_validation_error()` across `Settings.__init__` and `Settings.model_validate`.
- Hardened `validate_database_url_value()`, `mask_database_url()`, `redact_uri_credentials()`, and `DatabaseManager.initialize()` (`DatabaseInitializationError`).
- Added 17 parametrized invalid `DATABASE_URL` regression tests plus logging and `/health/ready` credential-safety tests.

---

## `v0.2.0` — Initial M02 Database & Migration System
- Added `DatabaseManager`, SQLAlchemy 2.x `Engine`/pooling/sessions, declarative `Base`, `Organization` & `User` models, Alembic config + initial `20261217_0001` migration, DB-aware `/health/ready` (`503` when configured DB is unavailable), enhanced System Status UI, standalone preview, and M02 documentation.
