# THREATNEX — M22 IOC Enrichment Engine Testing Report

## Summary
- **Branch:** `feat/m22-ioc-enrichment` (stacked on `feat/m21-ioc-validation-classification` @ `1d728d1`)
- **Migration Head:** `20261219_0017` (`17` revisions, `23` tables incl. `alembic_version`)
- **Overall Result:** **PASS**

## Automated QA Results

| Check | Command | Result | Exit Code |
| :--- | :--- | :--- | :--- |
| Backend Lint | `uv run --locked ruff check app alembic tests` | `All checks passed!` (`1` import-sort fixed) | `0` |
| Backend Format | `uv run --locked ruff format --check app alembic tests` | `151 files already formatted` | `0` |
| Backend Unit Suite | `uv run --locked pytest -v -m "not postgres_integration"` | **`173 passed, 1 deselected, 1 warning`** in `21.49s` | `0` |
| Offline Alembic DDL (upgrade) | `uv run --locked alembic upgrade 20261219_0016:20261219_0017 --sql` | Clean SQL, zero double-prefixed `ck_*` names | `0` |
| Offline Alembic DDL (downgrade) | `uv run --locked alembic downgrade 20261219_0017:20261219_0016 --sql` | Clean rollback SQL | `0` |
| Frontend Typecheck | `npm run typecheck` (`tsc --noEmit`) | Zero errors | `0` |
| Frontend Lint | `npm run lint` (`eslint src tests`) | Zero errors | `0` |
| Frontend Unit Suite | `npm run test` (`vitest run`) | **`21 passed (21)` files, `68 passed (68)` tests** in `16.91s` | `0` |
| Frontend Build | `npm run build` (`tsc --noEmit && vite build`) | `dist/assets/index-CPUGR4bo.js` **`442.00 kB`** (`110.95 kB` gzip) in `2.05s` | `0` |

> Non-blocking warning: `StarletteDeprecationWarning: Using httpx with starlette.testclient is deprecated; install httpx2 instead.` (`fastapi/testclient.py:1`).

## New M22 Test Coverage
- **`backend/tests/test_enrichment.py` (`6` tests, `httpx.MockTransport` ONLY — zero live internet calls):**
  - Public IPv4 `reverse_dns` (PTR) + `rdap` (org/country/CIDR) + `asn_geo_cymru` (ASN/`as_name`/`country_code`, country-level limitation).
  - Domain `dns_doh`, `url` host extraction, `email` domain-only extraction, `rdap`, and `tls_ct_crtsh` deduped issuers/CNs/SANs.
  - OPSEC guard: RFC1918 IP (`10.0.0.5`), private-IP URL (`http://192.168.1.10/admin`), and SHA-256 hash record `status='unsupported'` with `0` outbound calls.
  - HTTP `429` → `rate_limited`, `httpx.ReadTimeout` → `timeout`, redirect to `169.254.169.254` → `ssrf_blocked` (metadata host never hit).
  - `24h` TTL cache reuse (`force_refresh=False`, `0` calls, `served_from_cache=True`) vs `force_refresh=True` (`1` call) and audit event `enrichment.ioc_completed`.
  - Endpoints: provider catalog (`5` zero-key providers), viewer `403`, missing CSRF `403`, cross-org/missing IOC `404`, and `has_unavailable_data` notice.
- **`frontend/tests/EnrichmentView.test.tsx` (`3` tests):**
  - Unauthenticated sign-in prompt.
  - Runs enrichment with `X-CSRF-Token`, shows `Data Integrity Notice`, and renders defanged/plain-text indicators with `0` `<a>` tags.
  - Viewer role hides `Run Enrichment` button.
- **Updated existing tests:** `test_database.py`, `test_system_schema.py`, `test_dashboard_and_settings.py`, `DashboardView.test.tsx`.

## Live Neon `m02-test` Verification
- **Safety Pre-check:** `git check-ignore -v backend/.env.neon-test` (`.gitignore:3:.env.*`), mode `600`, `postgresql+psycopg://`, non-pooled host, `neondb / neondb_owner` (no secrets or endpoint hostname logged).
- **Server:** `PostgreSQL 18.7 (fc890652)`
- **Round-Trip:** `20261219_0016` → `upgrade head` (`20261219_0017`) → `downgrade 20261219_0016` → `upgrade head` (`20261219_0017 (head)`) — all `EXIT=0`.
- **Live Inspection:**
  - `ALEMBIC_HEAD: [('20261219_0017',)]`
  - `TABLE_COUNT: 23`
  - `ioc_enrichment_records`: `RLS=(True, True)`, policy `ioc_enrichment_records_tenant_isolation` (`ALL`), `5` `ck_*` constraints, `3` `ix_*` indexes.
  - `ioc_enrichment_runs`: `RLS=(True, True)`, policy `ioc_enrichment_runs_tenant_isolation` (`ALL`), `6` `ck_*` constraints, `2` `ix_*` indexes.

## Inherited Open Items
- `NOBYPASSRLS` runtime role & 2-org RLS query isolation probe: **`BLOCKED`** on Neon `neondb_owner` (`rolbypassrls=True`).
- Live `pg_dump` / `pg_restore`: **`NOT RUN`** (local PG client binaries absent).
- Dev-only npm audit findings `DEP-001`–`DEP-003` (`@vitest/mocker`, `vitest`, `tinypool`): **`OPEN`** (`npm audit fix --force` not run).
