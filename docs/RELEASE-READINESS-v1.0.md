# THREATNEX v1.0 — Release Readiness Summary

| Field | Value |
| :--- | :--- |
| **Product** | THREATNEX — AI-Powered Cyber Threat Intelligence Analyst Workbench |
| **Tagline** | Investigate. Correlate. Hunt. Understand. |
| **Release Candidate Branch** | `feat/m44-m45-hardening-pwa-release` |
| **Base `main` Commit** | `7975d7a1fc8f0d6cd8d863fb92b7811b89e27692` (untouched — awaiting owner-approved merge) |
| **Modules Delivered** | **M01–M45 + Priority Packages P1–P6** |
| **Database Schema** | Alembic head **`20261219_0032`** (`32` revisions, **`57`** live PostgreSQL 18.7 tables) |
| **Production Dependencies** | `npm audit --omit=dev`: **`0` vulnerabilities** |

## Quality Gates Summary
- **Backend Lint/Format:** `ruff check` (`All checks passed!`), `ruff format --check` (`253 files already formatted`)
- **Backend Unit & Security Suite:** **`238 passed, 1 deselected, 1 warning`**
- **Frontend Typecheck/Lint:** `tsc --noEmit` (`0` errors), `eslint src tests` (`0` errors)
- **Frontend Vitest Suite:** **`37/37` files, `109/109` tests passed**
- **Frontend Production Build:** Built in `2.12s`, **zero `>500 kB` chunk warnings** (largest vendor chunk: `react-vendor` `223.08 kB`)

## OWASP & Security Posture
- Strict security headers active (`nosniff`, `DENY`, `no-referrer`, `Permissions-Policy`, `COOP`, `CORP`, `CSP frame-ancestors 'none'`, `HSTS` in prod).
- Programmatic test verifies every protected `/api/v1/*` route enforces auth and every mutating route enforces CSRF.
- SSRF guards (`M09`) active on outbound feed, enrichment, AI, TAXII, and webhook URLs.
- Zero raw API keys/secrets in DB, frontend, Git, or logs (uppercase env-var references only).
- Zero auth tokens in `localStorage`; Service Worker (`sw.js`) strictly bypasses `/api/` and non-GET requests.
- `ENABLE` + `FORCE ROW LEVEL SECURITY` verified live on all tenant-scoped and hybrid tables.

## Residual Blockers Before Multi-Tenant Production
1. **`BLK-01` (`BLOCKED` — probe scripted):** Provision a dedicated `NOBYPASSRLS` PostgreSQL login role (Neon `neondb_owner` has `rolbypassrls=True`) and execute `scripts/verify_rls_and_backup.sh --rls-probe` against a disposable test DB.
2. **`BLK-02` (`NOT RUN` — probe scripted):** `psql`/`pg_dump`/`pg_restore` not installed locally (`sudo apt-get update && sudo apt-get install -y postgresql-client`). Once installed, run `scripts/verify_rls_and_backup.sh --backup-probe`.
3. **`BLK-03` (`OPEN` — dev-only):** `DEP-001`–`DEP-003` (`@vitest/mocker`, `vitest`, `tinypool`); `npm audit --omit=dev` confirms **`0` production vulnerabilities**.
4. **`BLK-04` (`OPEN` — non-blocking):** `1` `StarletteDeprecationWarning` in pytest (`httpx` vs `httpx2`).
5. **`BLK-05` (`NOT RUN`):** P1 visual screenshots pending manual browser capture.

## Operational Scripts (`OPS-01`)
- `scripts/verify_rls_and_backup.sh` (`--rls-probe`, `--backup-probe`, `bash -n` PASS, zero hardcoded credentials, exits cleanly w/ code `10` when PG client binaries are missing).
- `scripts/dev_smoke.sh` (end-to-end backend `ruff`/`pytest`, frontend `typecheck`/`lint`/`test`/`build`, and `npm audit --omit=dev`).
