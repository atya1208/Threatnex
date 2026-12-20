# M47 — Testing & Verification Report (`Zero-Infra CLI Scheduler & ₹0 Deployment Runbook`)

| Field | Value |
| :--- | :--- |
| **Module** | M47 — Zero-Infra CLI Scheduler & ₹0 Production Deployment Runbook |
| **Branch** | `feat/m47-cli-scheduler-deploy` (from `feat/m46-detection-rules-workbench` @ `b154616`) |
| **Migration** | None (`head` remains `20261219_0033`, **`58` tables**) |
| **Budget / New Deps** | ₹0 — zero new Python or npm dependencies (no Redis, Celery, Docker, or paid services) |
| **Status** | **COMPLETE (`./scripts/dev_smoke.sh` PASS)** |

## 1. Full Local QA Suite (`./scripts/dev_smoke.sh` — `EXIT=0`)

| Gate | Result |
| :--- | :--- |
| Backend `ruff check` | **PASS** (`All checks passed!`) |
| Backend `ruff format --check` | **PASS** (`263 files already formatted`) |
| Backend `pytest -q -m "not postgres_integration"` | **PASS** (`247 passed, 1 deselected, 1 warning in 22.76s`) |
| Frontend `tsc --noEmit` | **PASS** (`0` errors) |
| Frontend `eslint src tests` | **PASS** (`0` errors) |
| Frontend `vitest run` | **PASS** (`38/38` files, `111/111` tests in `27.56s`) |
| Frontend `vite build` | **PASS** (`2.50s`, zero `>500 kB` warnings; max `react-vendor` `223.08 kB`) |
| Production `npm audit --omit=dev` | **PASS** (`found 0 vulnerabilities`) |

## 2. New Unit Tests (`backend/tests/test_cli_scheduler.py` — `5` tests)

1. `test_cli_parser_and_validation` — verifies `--task`, `--dry-run`, `--max-items`, invalid choice rejection, and out-of-range exit code `2`.
2. `test_sanitize_error_redacts_url_credentials_and_tokens` — caught and verified fix for URL userinfo stripping (`user:pass@`) and `Bearer` / secret key-value redaction.
3. `test_dry_run_binds_tenant_context_without_mutations` — confirms `set_tenant_context` + `clear_tenant_context` run with zero commits and zero ingest/poll/notify calls.
4. `test_live_mode_isolates_org_errors_and_continues` — confirms a failing org/source does not abort subsequent orgs and error strings stay redacted.
5. `test_systemd_units_and_deploy_guide_have_no_hardcoded_secrets` — verifies hardening directives, `EnvironmentFile=`, timer cadence, and absence of hardcoded passwords/DB URLs.

## 3. Inherited Operational Notes

- `BLK-01`: Provision `NOBYPASSRLS` runtime role (`threatnex_app`) using SQL in `docs/DEPLOYMENT-ZERO-COST.md` before multi-tenant production traffic.
- `BLK-02`: Run `scripts/verify_rls_and_backup.sh --rls-probe --backup-probe` once `postgresql-client` is installed on the host.
- `DEP-001`–`DEP-003`: Dev-only npm audit advisories remain open without `--force`; `0` prod vulnerabilities.
