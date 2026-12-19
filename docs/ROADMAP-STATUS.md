# THREATNEX — Roadmap Status (`docs/ROADMAP-STATUS.md`)

| Field | Value |
| :--- | :--- |
| **Project** | THREATNEX — AI-Powered Cyber Threat Intelligence Analyst Workbench |
| **Tagline** | Investigate. Correlate. Hunt. Understand. |
| **Repository** | `https://github.com/atya1208/Threatnex.git` |
| **Active Verification Branch** | `feat/m02-lockfile-verification` (branched from `main` at `7975d7a`; `main` untouched) |
| **Checkout Version Baseline** | `0.2.2` (`backend/pyproject.toml` and `frontend/package.json`) |
| **Last Updated (UTC)** | `2026-12-18` |
| **First Incomplete Module** | **M02 — Database & Migration System** *(Tasks 1 & 2 passed; constraint naming fixed at `3b4a53c`; live Neon `m02-test` test **BLOCKED/FAIL** due to local DNS `REFUSED` for Neon endpoint hostname — uncommitted doc update)* |
| **Archive Reconciliation Note** | A separate standalone `ROADMAP-STATUS.md` outside this Git checkout references `THREATNEX-v0.7.1-M04-COMPLETE.zip` (`145` files). That archive is **not** present in this `80`-file Git checkout. All statuses below reflect strictly what exists and was verified in this repository. |

> **Governance Rule:** No module is marked `COMPLETE` until all mandatory runtime, test, database, build, and security gates have passed with real execution evidence.

---

## Phase 1 — Core Foundation (M01–M10)

| ID & Name | Status in This Repo | Backend | Frontend | Database | Security | Tests / QA | Docs | Preview | Remaining Blockers |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **M01 — Project Foundation** | **Implemented — Base Checks Passing** | Present (`main.py`, `core/`, `health.py`) | Present (`main.tsx`, `base.css`, `apiClient.ts`) | N/A | Loopback bind, CORS allowlist, log redaction, normalized errors | Live `ruff`, `pytest`, `tsc`, `eslint`, `vitest`, `vite build` PASS (via M02 Task 2) | Complete (`docs/modules/M01-project-foundation/`) | `docs/modules/M01-project-foundation/07-preview.html` | Tracked on `main` at `7975d7a` |
| **M02 — Database & Migration System** | **IN PROGRESS — Tasks 1 & 2 PASS; Live PG BLOCKED (DNS `REFUSED`)** | Present (`database.py`, `db/`, `alembic/`, `health.py`); Ruff PASS | Present (`SystemStatusPanel.tsx`); `tsc`, `eslint`, `vitest` (`5/5`), `vite build` PASS | Migration `20261217_0001` offline DDL & ORM parity PASS (`ck_*` double-prefix fixed); Neon `m02-test` URL configured (mode `600`, ignored, `postgresql+psycopg://`, no `-pooler`) but DNS returned `REFUSED` | Credential-leakage hardening verified (`17` parametrized tests PASS; live failure redacted cleanly); `3` dev-only `npm audit` risks open (`DEP-001`–`DEP-003`); untracked `backend/neon-download.txt` flagged | `uv.lock` + `uv sync --locked --dev` PASS; `package-lock.json` + `npm ci` PASS; `ruff check`/`format` PASS; `pytest -v` `42 passed, 1 skipped`; `pytest -m postgres_integration` **`1 failed`** (`PYTEST_PG_EXIT=1`, DNS `REFUSED`); **Alembic round-trip NOT RUN** | Updated locally (`uncommitted`) | `docs/modules/M02-database-migration/THREATNEX-M02-Preview.html` (preserved) | Resolve local DNS `REFUSED` (or verify Neon endpoint / install native PG 18), run Alembic round-trip + `pytest -m postgres_integration`, remove `backend/neon-download.txt`, triage `DEP-001`–`DEP-003`, PR merge approval |
| **M03–M10** | **Not Present in This Checkout** | Not started here | Not started here | Not started here | Not started here | `NOT RUN` | Not started here | None here | Held strictly behind M02 completion and owner approval |

---

## Dependency Risk Register Reference
See [M02-Testing-Report.md](modules/M02-database-migration/M02-Testing-Report.md) (`Section 2.2`) for open dev-only npm advisories `DEP-001` (`@vitest/mocker`), `DEP-002` (`vitest`), and `DEP-003` (`tinypool`). `npm audit fix --force` was **not** run; `0` newly discovered vulnerabilities during Task 2.
