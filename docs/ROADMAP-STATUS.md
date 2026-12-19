# THREATNEX — Roadmap Status (`docs/ROADMAP-STATUS.md`)

| Field | Value |
| :--- | :--- |
| **Project** | THREATNEX — AI-Powered Cyber Threat Intelligence Analyst Workbench |
| **Tagline** | Investigate. Correlate. Hunt. Understand. |
| **Repository** | `https://github.com/atya1208/Threatnex.git` |
| **Active Verification Branch** | `feat/m02-lockfile-verification` (branched from `main` at `7975d7a`; `main` untouched) |
| **Checkout Version Baseline** | `0.2.2` (`backend/pyproject.toml` and `frontend/package.json`) |
| **Last Updated (UTC)** | `2026-12-18` |
| **First Incomplete Module** | **M02 — Database & Migration System** *(All offline M02 deliverables complete in Task B — uncommitted on `a3ed3ef`; live PostgreSQL round-trip, `postgres_integration`, and backup/restore execution remain **BLOCKED/PENDING**)* |
| **Archive Reconciliation Note** | Live Git (`feat/m02-lockfile-verification` @ `a3ed3ef`) is the authoritative baseline. Earlier standalone references to `THREATNEX-v0.7.1-M04-COMPLETE.zip` (`145` files), `v0.6.0`, `v0.6.1`, and `v0.7.0-preverify` are **not present on disk** and cannot be verified. |

> **Governance Rule:** No module is marked `COMPLETE` until all mandatory runtime, test, database, build, and security gates have passed with real execution evidence.

---

## Phase 1 — Core Foundation (M01–M10)

| ID & Name | Status in This Repo | Backend | Frontend | Database | Security | Tests / QA | Docs | Preview | Remaining Blockers |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **M01 — Project Foundation** | **Implemented — Base Checks Passing** | Present (`main.py`, `core/`, `health.py`) | Present (`main.tsx`, `base.css`, `apiClient.ts`) | N/A | Loopback bind, CORS allowlist, log redaction, normalized errors | Live `ruff`, `pytest`, `tsc`, `eslint`, `vitest`, `vite build` PASS | Complete (`docs/modules/M01-project-foundation/`) | `docs/modules/M01-project-foundation/07-preview.html` | Pending merge of `feat/m02-lockfile-verification` to `main` (`7975d7a`) |
| **M02 — Database & Migration System** | **IN PROGRESS — All Offline Work PASS; Live PG Gate BLOCKED** | Present (`database.py`, `db/`, `alembic/`, `health.py`, `system.py`); Ruff PASS | Present (`SystemStatusPanel.tsx`, `SchemaInspectorPanel.tsx`, theme toggle); `tsc`, `eslint`, `vitest` (`9/9`), `vite build` PASS | Migration `20261217_0001` offline DDL & ORM parity PASS (`ck_*` fixed); `alembic.ini` warning cleared; **live PG round-trip NOT RUN** | Credential masking & 17 invalid-URL tests + `/system/schema` leak test PASS; `verify-m02.sh` hardened (6/6 offline tests PASS); `3` dev-only `npm audit` risks open (`DEP-001`–`DEP-003`) | `uv.lock` + `uv sync --locked --dev` PASS; `package-lock.json` + `npm ci` PASS; `ruff` PASS; `pytest` **`44 passed, 1 skipped`**; `vitest` **`9/9`**; `vite build` PASS; **`postgres_integration` FAIL (DNS `REFUSED`)**; **backup/restore untested live** | Complete (`M02-Backup-Restore-Guide.md`, `M02-Acceptance-Report.md`, Testing/ChangeLog/Hinglish updated — uncommitted) | `THREATNEX-M02-Preview.html` (**refreshed & safe-DOM verified**) | Live PostgreSQL Alembic round-trip, `pytest -m postgres_integration`, live `pg_dump`/`pg_restore` test, `DEP-001`–`DEP-003` triage, owner approval & PR merge |
| **M03–M10** | **Not Present in This Checkout** | Not started here | Not started here | Not started here | Not started here | `NOT RUN` | Not started here | None here | Held strictly behind M02 completion and owner approval |

---

## Dependency Risk Register Reference
See [M02-Testing-Report.md](modules/M02-database-migration/M02-Testing-Report.md) (`Section 2.2`) for open dev-only npm advisories `DEP-001` (`@vitest/mocker`), `DEP-002` (`vitest`), and `DEP-003` (`tinypool`). `npm audit fix --force` was **not** run; `0` newly discovered vulnerabilities during Task 2.
