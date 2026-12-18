# THREATNEX M02 — Change Log (`v0.1.0` → `v0.2.2`)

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
