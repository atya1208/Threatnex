# THREATNEX — M21 IOC Validation & Classification Testing Report

## Summary
- **Branch:** `feat/m21-ioc-validation-classification` (stacked on `feat/m20-bulk-ioc-import` @ `03e0690`)
- **Migration Head:** `20261219_0016` (`16` revisions, `21` tables incl. `alembic_version`)
- **Overall Result:** **PASS**

## Automated QA Results

| Check | Command | Result | Exit Code |
| :--- | :--- | :--- | :--- |
| Backend Lint | `uv run --locked ruff check app alembic tests` | `All checks passed!` | `0` |
| Backend Format | `uv run --locked ruff format --check app alembic tests` | `144 files already formatted` | `0` |
| Backend Unit Suite | `uv run --locked pytest -v -m "not postgres_integration"` | **`167 passed, 1 deselected, 1 warning`** in `11.20s` | `0` |
| Offline Alembic DDL (upgrade) | `uv run --locked alembic upgrade 20261219_0015:20261219_0016 --sql` | Clean SQL, zero double-prefixed `ck_*` names | `0` |
| Offline Alembic DDL (downgrade) | `uv run --locked alembic downgrade 20261219_0016:20261219_0015 --sql` | Clean rollback SQL | `0` |
| Frontend Typecheck | `npm run typecheck` (`tsc --noEmit`) | Zero errors | `0` |
| Frontend Lint | `npm run lint` (`eslint src tests`) | Zero errors | `0` |
| Frontend Unit Suite | `npm run test` (`vitest run`) | **`20 passed (20)` files, `65 passed (65)` tests** in `14.33s` | `0` |
| Frontend Build | `npm run build` (`tsc --noEmit && vite build`) | `dist/assets/index-BBO6o2p3.js` **`431.65 kB`** (`108.70 kB` gzip) in `1.73s` | `0` |

> Non-blocking warning: `StarletteDeprecationWarning: Using httpx with starlette.testclient is deprecated; install httpx2 instead.` (`fastapi/testclient.py:1`).

## New M21 Test Coverage
- **`backend/tests/test_ioc_classification.py` (`4` tests):**
  - IPv4/IPv6 classification: RFC1918 private, RFC6598 CGNAT, loopback, RFC5737 documentation (`198[.]51[.]100[.]12`), ULA IPv6 (`fd00::1`), and public IPv4 (`93.184.216.34`).
  - Domain (`idn_punycode`, `dynamic_dns`, `high_entropy_label`), URL (`url_with_ip_host`, `url_with_custom_port`, embedded `@` rejected), hash (`weak_hash_md5`, `empty_file_hash`, `placeholder_hash`), and email (`free_webmail` vs `organizational_email`).
  - Auto-classification hooks verified in M19 `create_or_merge_ioc` and M20 `execute_bulk_import`.
  - Endpoints: missing CSRF `403`, `101`-item inspect cap `422`, dry-run summary (`valid=1, warning=1, invalid=1`), viewer `403` on `/reclassify`, audit event `ioc_classification.reclassify_completed`.
- **`frontend/tests/IocClassificationView.test.tsx` (`3` tests):**
  - Unauthenticated sign-in prompt.
  - Offline inspect sends `X-CSRF-Token`, renders defanged IOC non-clickably (`0` `<a>` tags), displays `private (non-routable)`.
  - Viewer keeps `Validate & Classify` and hides `Reclassify Stored IOCs`.
- **Updated existing tests:** `test_database.py`, `test_system_schema.py`, `test_dashboard_and_settings.py`, `DashboardView.test.tsx`.

## Live Neon `m02-test` Verification
- **Safety Pre-check:** `git check-ignore -v backend/.env.neon-test` (`.gitignore:3:.env.*`), mode `600`, `postgresql+psycopg://`, non-pooled host, `neondb / neondb_owner` (no secrets or endpoint hostname logged).
- **Server:** `PostgreSQL 18.7 (fc890652) on aarch64-unknown-linux-gnu`
- **Round-Trip:** `20261219_0015` → `upgrade head` (`20261219_0016`) → `downgrade 20261219_0015` → `upgrade head` (`20261219_0016 (head)`) — all `EXIT=0`.
- **Live Inspection:**
  - `TABLE_COUNT: 21`
  - `IOCS_NEW_COLS` (`7`): `classification_metadata`, `classified_at`, `ioc_subtype`, `is_routable`, `network_scope`, `validation_status`, `validation_warnings`.
  - `IOCS_NEW_CHECKS` (`2`): `ck_iocs_network_scope_valid`, `ck_iocs_validation_status_valid`.
  - `IOCS_NEW_INDEXES` (`3`): `ix_iocs_ioc_subtype`, `ix_iocs_network_scope`, `ix_iocs_validation_status`.
  - `IOCS_RLS_FLAGS: (True, True)` (intact).

## Inherited Open Items
- `NOBYPASSRLS` runtime role & 2-org RLS query isolation probe: **`BLOCKED`** on Neon `neondb_owner` (`rolbypassrls=True`).
- Live `pg_dump` / `pg_restore`: **`NOT RUN`** (local PG client binaries absent).
- Dev-only npm audit findings `DEP-001`–`DEP-003` (`@vitest/mocker`, `vitest`, `tinypool`): **`OPEN`** (`npm audit fix --force` not run).
