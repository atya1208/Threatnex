# THREATNEX — M17 Deduplication & Correlation Testing Report

## Summary
- **Branch:** `feat/m17-deduplication-correlation` (stacked on `feat/m16-content-processing` @ `f40128d`)
- **Migration Head:** `20261219_0012` (`12` revisions, `17` tables incl. `alembic_version`)
- **Overall Result:** **PASS**

## Automated QA Results

| Check | Command | Result | Exit Code |
| :--- | :--- | :--- | :--- |
| Backend Lint | `uv run --locked ruff check app alembic tests` | `All checks passed!` | `0` |
| Backend Format | `uv run --locked ruff format --check app alembic tests` | `117 files already formatted` | `0` |
| Backend Unit Suite | `uv run --locked pytest -v -m "not postgres_integration"` | **`132 passed, 1 deselected, 1 warning`** in `14.36s` | `0` |
| Offline Alembic DDL (upgrade) | `uv run --locked alembic upgrade 20261219_0011:20261219_0012 --sql` | Clean SQL, zero double-prefixed `ck_*` names | `0` |
| Offline Alembic DDL (downgrade) | `uv run --locked alembic downgrade 20261219_0012:20261219_0011 --sql` | Clean rollback SQL, policies dropped cleanly | `0` |
| Frontend Typecheck | `npm run typecheck` (`tsc --noEmit`) | Zero errors | `0` |
| Frontend Lint | `npm run lint` (`eslint src tests`) | Zero errors | `0` |
| Frontend Unit Suite | `npm run test` (`vitest run`) | **`16 passed (16)` files, `53 passed (53)` tests** in `13.15s` | `0` |
| Frontend Build | `npm run build` (`tsc --noEmit && vite build`) | `dist/assets/index-a8AdVSxy.js` **`375.86 kB`** (`99.40 kB` gzip) in `2.09s` | `0` |

> Non-blocking warning: `StarletteDeprecationWarning: Using httpx with starlette.testclient is deprecated; install httpx2 instead.` (`fastapi/testclient.py:1`).

## New M17 Test Coverage
- **`backend/tests/test_correlation.py` (`4` tests):**
  - Exact duplicate detection (`normalized_fingerprint`), canonical pair ordering (`left_item_id < right_item_id`), hybrid `organization_id` assignment.
  - Cross-org isolation (two distinct orgs never linked even on identical fingerprint/hash), near duplicate (Jaccard `>= 0.65`), precedence (`shared_ioc` > `shared_cve`), and `shared_mitre` (`>= 2` techniques).
  - Idempotent `run_correlation_job`: preserves analyst `confirmed` review state & `analyst_assessment` epistemic label across re-runs, preserves original `intelligence_items` provenance, emits `correlation.run_completed`.
  - RBAC/CSRF/audit guards: viewer `403` on `/run` & `/review`, missing CSRF `403`, analyst `403` on `scope='all'` and shared-link reviews, analyst own-org confirmation upgrades `epistemic_label` to `'analyst_assessment'` and emits `correlation.reviewed`.
- **`frontend/tests/CorrelationView.test.tsx` (`3` tests):**
  - Unauthenticated sign-in prompt.
  - Side-by-side provenance links with `rel="noopener noreferrer"`, defanged plain-text shared IOC badges (**strictly 2 `<a>` tags total — zero links on IOCs**), CSRF header sent on `PATCH /review`.
  - Viewer hides Run, Confirm, and Dismiss controls.
- **Updated existing tests:** `test_database.py`, `test_system_schema.py`, `test_dashboard_and_settings.py`, `DashboardView.test.tsx` (`20261219_0012`, `12` revisions, `16` ORM tables, `total_correlations`, `duplicate_links`).

## Live Neon `m02-test` Verification
- **Safety Pre-check:** `git check-ignore -v backend/.env.neon-test` (`.gitignore:3:.env.*`), mode `600`, `postgresql+psycopg://`, non-pooled host, `neondb / neondb_owner` (no secrets or endpoint hostname logged).
- **Server:** `PostgreSQL 18.7 (fc890652) on aarch64-unknown-linux-gnu`
- **Round-Trip:** `20261219_0011` → `upgrade head` (`20261219_0012`) → `downgrade 20261219_0011` → `upgrade head` (`20261219_0012 (head)`) — all `EXIT=0`.
- **Live Inspection:**
  - `TABLE_COUNT: 17`
  - `intelligence_correlations`: `RLS_FLAGS: (True, True)`, `4` policies (`_delete`, `_insert`, `_read`, `_update`), `5` `ck_*` constraints (`epistemic_label_valid`, `left_lt_right`, `relation_type_valid`, `review_status_valid`, `similarity_score_range`), `8` indexes (incl. `uq_intel_corr_org_pair`, `uq_intel_corr_shared_pair`).
  - `correlation_runs`: `RLS_FLAGS: (True, True)`, `4` policies (`_delete`, `_insert`, `_read`, `_update`), `7` `ck_*` constraints (`duration_ms_non_negative`, `exact_duplicates_found_non_negative`, `items_compared_non_negative`, `links_created_non_negative`, `links_updated_non_negative`, `scope_valid`, `status_valid`), `3` indexes.

## Inherited Open Items
- `NOBYPASSRLS` runtime role & 2-org RLS query isolation probe: **`BLOCKED`** on Neon `neondb_owner` (`rolbypassrls=True`).
- Live `pg_dump` / `pg_restore`: **`NOT RUN`** (local PG client binaries absent).
- Dev-only npm audit findings `DEP-001`–`DEP-003` (`@vitest/mocker`, `vitest`, `tinypool`): **`OPEN`** (`npm audit fix --force` not run).
