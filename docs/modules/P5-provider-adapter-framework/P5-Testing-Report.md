# P5 — Provider-Adapter Framework Testing Report

- **Date (UTC):** `2026-12-19`
- **Branch:** `feat/p5-provider-adapter-framework` (stacked on `feat/p4-topic-recommender` @ `6a25c5c`)
- **Migration:** `20261219_0027_provider_adapter_registry.py`

## Backend Quality Gates
| Gate | Command | Result | Exit Code |
| :--- | :--- | :--- | :--- |
| Ruff check | `uv run --locked ruff check app alembic tests` | `All checks passed!` | `0` |
| Ruff format | `uv run --locked ruff format --check app alembic tests` | `213 files already formatted` | `0` |
| Pytest unit suite | `uv run --locked pytest -q -m "not postgres_integration"` | **`215 passed, 1 deselected, 1 warning`** (`17.41s`) | `0` |
| Offline upgrade SQL | `alembic upgrade 20261219_0026:20261219_0027 --sql` | `CK_COUNT=25 DOUBLE_PREFIX=NONE (PASS)` | `0` |
| Offline downgrade SQL | `alembic downgrade 20261219_0027:20261219_0026 --sql` | `CK_COUNT=12 DOUBLE_PREFIX=NONE (PASS) DOWN_DROP_COUNT=28` | `0` |

### New Backend Tests (`backend/tests/test_provider_adapters.py` — 5 tests, `httpx.MockTransport` only)
1. `test_secret_env_var_validation_rejects_raw_keys`
2. `test_starter_catalog_and_m22_adapter_wrappers`
3. `test_first_epss_and_cisa_kev_adapters_mocked` (`ok`, `no_data`, `timeout`, `429 -> quota_exhausted`, `CWE` merge, quota increment, health `healthy`)
4. `test_confidential_ioc_privacy_gate_and_quota_exhaustion` (`tlp_red` -> `409 PRIVACY_CONFIRMATION_REQUIRED`, confirmed -> `quota_exhausted` without network call, `rate_limited` health state)
5. `test_catalog_admin_rbac_missing_key_409_and_no_secret_leak` (analyst `403`, unset env var `409`, secret value never leaked, raw key `422`)

Updated tests: `test_database.py`, `test_system_schema.py`, `test_dashboard_and_settings.py` (head `20261219_0027`, `27` revisions, `46` tables, `enabled_providers`/`degraded_providers`).

## Frontend Quality Gates
| Gate | Command | Result | Exit Code |
| :--- | :--- | :--- | :--- |
| TypeScript | `npm run typecheck` (`tsc --noEmit`) | 0 errors | `0` |
| ESLint | `npm run lint` (`eslint src tests`) | 0 errors | `0` |
| Vitest | `npm run test` (`vitest run`) | **`31/31` files, `96/96` tests passed** (`21.54s`) | `0` |
| Vite Build | `npm run build` (`tsc --noEmit && vite build`) | Built in `2.12s`, **zero `>500 kB` chunk warnings** | `0` |

### Vite Chunk Sizes
- `dist/assets/p4-recommender-Cc9XHHNp.js`: **`14.83 kB`** (`4.07 kB` gzip)
- `dist/assets/p2-reports-DRqzgDUf.js`: **`21.47 kB`** (`5.65 kB` gzip)
- `dist/assets/p3-hunting-D_TYGWIJ.js`: **`24.65 kB`** (`6.84 kB` gzip)
- `dist/assets/index-DeJw3DWU.js`: **`43.99 kB`** (`12.68 kB` gzip)
- `dist/assets/phase3-iocs-ZYKzrBMf.js`: **`69.38 kB`** (`13.52 kB` gzip)
- `dist/assets/phase3-intel-Bb5YHCu_.js`: **`83.97 kB`** (`11.98 kB` gzip)
- `dist/assets/phase2-feeds-D3jzXdrf.js`: **`96.03 kB`** (`17.15 kB` gzip)
- `dist/assets/react-vendor-CI6SGl1L.js`: **`223.08 kB`** (`69.10 kB` gzip)

## Live Neon `m02-test` Verification (`PostgreSQL 18.7`, `neondb / neondb_owner`, direct non-pooled host)
- `backend/.env.neon-test`: git-ignored (`.gitignore:3:.env.*`), mode `600`, `postgresql+psycopg://`, non-pooled host.
- Round-trip: `upgrade head` (`RC=0`) → `downgrade 20261219_0026` (`RC=0`) → `upgrade head` (`RC=0`).
- **`FINAL_REV=20261219_0027 TABLE_COUNT=46`**.
- `enrichment_provider_configs`: `RLS=(True, True)`, `enrichment_provider_configs_tenant_isolation (ALL)`, `CK=13`, `DBL_CK=0`, `UQ=['uq_enrich_provider_org_key']`, `IX=['ix_enrich_provider_org_enabled_cat']`.
- `intelligence_sources`: 10 new cols, `RLS=(True, True)`.
- `vulnerabilities`: 4 new cols (`epss_date`, `epss_percentile`, `epss_score`, `epss_updated_at`), `RLS=(True, True)`.
- `ioc_enrichment_records`: updated `provider_valid` (slug regex) & `status_valid` (10 statuses incl. backward-compatible `rate_limited`/`error`), `RLS=(True, True)`.

## Inherited Open Items
- `NOBYPASSRLS` runtime DB role & 2-org RLS query probe: **`BLOCKED`** (`neondb_owner` has `rolbypassrls=True`).
- Live `pg_dump` / `pg_restore`: **`NOT RUN`** (local PG client binaries absent).
- Dev-only npm audit advisories `DEP-001`–`DEP-003`: **`OPEN`** (no `--force` run).
- `StarletteDeprecationWarning` (`httpx` / `starlette.testclient`): **`OPEN`** (non-blocking).
- P1 manual browser screenshots: **`NOT RUN`**.
