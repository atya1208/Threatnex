# THREATNEX — M19 IOC Manager Testing Report

## Summary
- **Branch:** `feat/m19-ioc-manager` (stacked on `feat/m18-bookmark-archive` @ `8a9f081`)
- **Migration Head:** `20261219_0014` (`14` revisions, `19` tables incl. `alembic_version`)
- **Overall Result:** **PASS**

## Automated QA Results

| Check | Command | Result | Exit Code |
| :--- | :--- | :--- | :--- |
| Backend Lint | `uv run --locked ruff check app alembic tests` | `All checks passed!` | `0` |
| Backend Format | `uv run --locked ruff format --check app alembic tests` | `130 files already formatted` | `0` |
| Backend Unit Suite | `uv run --locked pytest -v -m "not postgres_integration"` | **`158 passed, 1 deselected, 1 warning`** in `10.58s` | `0` |
| Offline Alembic DDL (upgrade) | `uv run --locked alembic upgrade 20261219_0013:20261219_0014 --sql` | Clean SQL, zero double-prefixed `ck_*` names | `0` |
| Offline Alembic DDL (downgrade) | `uv run --locked alembic downgrade 20261219_0014:20261219_0013 --sql` | Clean rollback SQL, policy dropped cleanly | `0` |
| Frontend Typecheck | `npm run typecheck` (`tsc --noEmit`) | Zero errors | `0` |
| Frontend Lint | `npm run lint` (`eslint src tests`) | Zero errors | `0` |
| Frontend Unit Suite | `npm run test` (`vitest run`) | **`18 passed (18)` files, `59 passed (59)` tests** in `14.49s` | `0` |
| Frontend Build | `npm run build` (`tsc --noEmit && vite build`) | `dist/assets/index-BP7CP-ph.js` **`408.31 kB`** (`104.69 kB` gzip) in `1.86s` | `0` |

> Non-blocking warning: `StarletteDeprecationWarning: Using httpx with starlette.testclient is deprecated; install httpx2 instead.` (`fastapi/testclient.py:1`).

## New M19 Test Coverage
- **`backend/tests/test_iocs.py` (`22` test cases):**
  - All 8 IOC types valid + defanged normalization (`ipv4`, `ipv6`, `domain`, `url`, `md5`, `sha1`, `sha256`, `email`).
  - `11` invalid indicator rejections (bad octets, bad IPv6, `.exe`/`.pdf` pseudo-domains, IP literal as domain, `javascript:` URL, wrong hash lengths, control chars including trailing `\n`).
  - Duplicate policy: `reject` → `409 Conflict` with `ioc_id`; `merge_sighting` increments `sighting_count`, merges lowercase tags, preserves original `source_name` & `first_seen_at`, emits `ioc.sighting_merged`.
  - Formula-injection neutralization (`=`, `+`, `-`, `@`, `\t`) & defanged-only CSV export.
  - RBAC/CSRF/SSRF/immutability: viewer `403`, missing CSRF `403`, `source_reference_url` SSRF `422`, `normalized_value` rejected on `PATCH` (`422`), CSV export returns `attachment;`.
- **`frontend/tests/IocManagerView.test.tsx` (`3` tests):**
  - Unauthenticated sign-in prompt.
  - Renders `defanged_value` strictly as non-clickable text (**only 1 `<a>` tag for `Reference` with `rel="noopener noreferrer"`**), honest `First seen: Not provided`, `sightings: 3`, CSRF header sent on `POST /iocs`.
  - Viewer hides Add/Edit/Delete controls while keeping Copy Defanged and Export Defanged CSV available.
- **Updated existing tests:** `test_database.py`, `test_system_schema.py`, `test_dashboard_and_settings.py`, `DashboardView.test.tsx`.

## Live Neon `m02-test` Verification
- **Safety Pre-check:** `git check-ignore -v backend/.env.neon-test` (`.gitignore:3:.env.*`), mode `600`, `postgresql+psycopg://`, non-pooled host, `neondb / neondb_owner` (no secrets or endpoint hostname logged).
- **Server:** `PostgreSQL 18.7 (fc890652) on aarch64-unknown-linux-gnu`
- **Round-Trip:** `20261219_0013` → `upgrade head` (`20261219_0014`) → `downgrade 20261219_0013` → `upgrade head` (`20261219_0014 (head)`) — all `EXIT=0`.
- **Live Inspection:**
  - `TABLE_COUNT: 19`
  - `IOCS_RLS_FLAGS: (True, True)`
  - `IOCS_POLICIES: [('iocs_tenant_isolation', 'ALL')]`
  - `IOCS_CHECKS`: `11` short-named `ck_iocs_*` constraints.
  - `IOCS_INDEXES`: `7` indexes including `uq_iocs_org_type_normalized`.

## Inherited Open Items
- `NOBYPASSRLS` runtime role & 2-org RLS query isolation probe: **`BLOCKED`** on Neon `neondb_owner` (`rolbypassrls=True`).
- Live `pg_dump` / `pg_restore`: **`NOT RUN`** (local PG client binaries absent).
- Dev-only npm audit findings `DEP-001`–`DEP-003` (`@vitest/mocker`, `vitest`, `tinypool`): **`OPEN`** (`npm audit fix --force` not run).
