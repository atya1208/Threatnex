# THREATNEX — Master Agent Prompt for Phase 1 Completion (M01–M10)

Copy and paste the prompt below directly into the **AI Coding Agent** inside your GitHub Codespace (for example, **GitHub Copilot Chat in Agent Mode** inside VS Code Web):

---

```text
You are the Lead Full-Stack & Application Security Engineer working inside this GitHub Codespace on the existing THREATNEX repository (Modular Monolith: React 19 + TypeScript + Vite + Python + FastAPI + SQLAlchemy 2.x + Alembic + native PostgreSQL).

Follow these rules strictly:
- Do NOT rewrite M01 or M02 from scratch. Preserve all existing working features, middleware, security fixes (including hide_input_in_errors=True and sanitize_validation_error), and documentation.
- Do NOT introduce Docker, Kubernetes, Redis, Kafka, Elasticsearch, or paid services.
- Never fabricate test results. Run every command yourself and record actual PASS/FAIL output.
- Work incrementally, module by module, committing after each verified module.

STEP 1 — CLOSE & VERIFY M02 GATE FIRST (MANDATORY BEFORE M03):
1. Run `bash scripts/verify-m02.sh`.
2. If any check fails, inspect the error, fix the root cause without weakening validation/security, and re-run until ALL 10 checks PASS (genuine backend/uv.lock, genuine frontend/package-lock.json, uv sync --locked --dev, ruff, pytest, live PostgreSQL Alembic upgrade->downgrade->upgrade on threatnex_test, pytest -m postgres_integration, npm ci, tsc, eslint, vitest, vite build, and live /health/live + /health/ready smoke check).
3. Update `docs/modules/M02-database-migration/M02-Testing-Report.md` with the actual passing evidence from `reports/m02-verification.log`.
4. Commit M02 verification (`git add -A && git commit -m "chore(m02): verify lockfiles, tests, and PostgreSQL migrations"`).

STEP 2 — IMPLEMENT PHASE 1 MODULES INCREMENTALLY (M03–M10):
Only after M02 passes 100%, implement the remaining Phase 1 modules in strict dependency order inside this same integrated project:

1. M09 — Security Foundation:
   - Centralized outbound SSRF guard (blocks loopback, RFC1918, link-local, metadata IPs after DNS resolution; safe redirect policy), HTTP security headers middleware, login/API rate-limiting hooks, safe file-upload validation helpers, and security unit tests.
2. M03 — Authentication:
   - Alembic migration adding `password_hash` (Argon2id via `argon2-cffi` / `pwdlib`), `user_sessions`, and login lockout/attempt tracking.
   - Secure register/bootstrap-admin, login, logout, current-user (`/api/v1/auth/me`) endpoints using HTTP-only SameSite cookies + CSRF double-submit/header protection.
   - Never expose password hashes or session tokens in logs or responses.
3. M04 — User & Role Management (RBAC + Hybrid Multi-Tenant RLS Foundation):
   - Alembic migration adding roles (`admin`, `analyst`, `viewer`), organization memberships, and tenant-isolation helpers.
   - Explicit server-side RBAC dependencies + PostgreSQL Row-Level Security (RLS) policy helper for organization-private tables (clearly documented and tested on `threatnex_test`).
4. M08 — Activity Audit Log:
   - Append-only `audit_logs` table (migration + model + service) recording actor, organization, action, entity type/ID, request_id, timestamp, and sanitized metadata for auth, RBAC, workspace, and settings changes.
   - Read-only filterable audit log API + UI view.
5. M05 — Application Shell & Navigation:
   - Upgrade React frontend into the THREATNEX Cyber Intelligence Operations Console: Dark and Light theme toggle (deep navy, slate, cyan, restrained teal accents), responsive desktop sidebar + mobile drawer, reusable UI components (buttons, cards, badges, tables, forms), protected routing, and explicit loading/empty/error/offline states.
   - Preserve the M02 System & Database Status panel inside System Health / Settings.
6. M06 — Analyst Dashboard:
   - Backend summary API backed by real PostgreSQL counts (active workspace tasks, recent audit activity, system & database health, organization info — zero fabricated threat metrics).
   - Responsive dashboard UI consuming real API data.
7. M07 — Analyst Workspace:
   - Organization-isolated `analyst_tasks` and `analyst_notes` tables (Alembic migration + PostgreSQL RLS + explicit org authorization checks) with CRUD APIs and UI for daily tasks, notes, and saved search placeholders.
   - Include cross-organization isolation test proving Organization A cannot read or modify Organization B's tasks or notes.
8. M10 — User Settings:
   - `user_settings` table (Alembic migration) storing theme preference, timezone, and optional provider/AI feature toggles (AI disabled by default; zero plaintext third-party secrets exposed to frontend).
   - Settings API + UI synced with the app shell theme.

FOR EVERY MODULE (M09, M03, M04, M08, M05, M06, M07, M10):
- Keep `backend/uv.lock` and `frontend/package-lock.json` updated cleanly whenever dependencies change.
- Run `uv run ruff check app alembic tests`, `uv run pytest -v`, live PostgreSQL Alembic round-trip + integration tests on `threatnex_test`, and `npm run typecheck && npm run lint && npm run test && npm run build`.
- Create beginner-friendly Hinglish documentation in `docs/modules/MXX-<slug>/` (Requirements, Design, Testing Report with real output, and Hinglish Learning Notes).
- Save test logs in `reports/phase1-test-logs/`.

STEP 3 — FINAL PHASE 1 VERIFICATION & PACKAGING:
1. Run the full backend + PostgreSQL integration + frontend test and production build suite and save logs under `reports/phase1-test-logs/`.
2. Write `PHASE1-SETUP-GUIDE.md` (exact commands to run the finished Phase 1 app on Ubuntu or Codespaces) and `PHASE1-COMPLETION-REPORT.md` (module-wise PASS/FAIL/NOT TESTED table for M01–M10 with real evidence).
3. Run `bash scripts/package-phase1.sh` to generate the clean, verified archive `exports/THREATNEX-Phase1-v1.0.0.zip`.
4. Commit all work to Git and present the final summary, real test results, and download instructions for `exports/THREATNEX-Phase1-v1.0.0.zip`.
```
