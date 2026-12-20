# THREATNEX — M18 Intelligence Bookmark & Archive Testing Report

## Summary
- **Branch:** `feat/m18-bookmark-archive` (stacked on `feat/m17-deduplication-correlation` @ `7ae542a`)
- **Migration Head:** `20261219_0013` (`13` revisions, `18` tables incl. `alembic_version`)
- **Overall Result:** **PASS** (completes Phase 2 M11–M18)

## Automated QA Results

| Check | Command | Result | Exit Code |
| :--- | :--- | :--- | :--- |
| Backend Lint | `uv run --locked ruff check app alembic tests` | `All checks passed!` | `0` |
| Backend Format | `uv run --locked ruff format --check app alembic tests` | `123 files already formatted` | `0` |
| Backend Unit Suite | `uv run --locked pytest -v -m "not postgres_integration"` | **`136 passed, 1 deselected, 1 warning`** in `10.50s` | `0` |
| Offline Alembic DDL (upgrade) | `uv run --locked alembic upgrade 20261219_0012:20261219_0013 --sql` | Clean SQL, zero double-prefixed `ck_*` names | `0` |
| Offline Alembic DDL (downgrade) | `uv run --locked alembic downgrade 20261219_0013:20261219_0012 --sql` | Clean rollback SQL, policy dropped cleanly | `0` |
| Frontend Typecheck | `npm run typecheck` (`tsc --noEmit`) | Zero errors | `0` |
| Frontend Lint | `npm run lint` (`eslint src tests`) | Zero errors | `0` |
| Frontend Unit Suite | `npm run test` (`vitest run`) | **`17 passed (17)` files, `56 passed (56)` tests** in `12.72s` | `0` |
| Frontend Build | `npm run build` (`tsc --noEmit && vite build`) | `dist/assets/index-IhOojx7L.js` **`389.58 kB`** (`101.50 kB` gzip) in `1.75s` | `0` |

> Non-blocking warning: `StarletteDeprecationWarning: Using httpx with starlette.testclient is deprecated; install httpx2 instead.` (`fastapi/testclient.py:1`).

## New M18 Test Coverage
- **`backend/tests/test_bookmarks.py` (`4` tests):**
  - Tag normalization (trim, lowercase, deduplicate, max `20`).
  - Intel item bookmark creation snapshots verbatim provenance (`published_at_snapshot=None` preserved honestly), normalizes folder & tags, emits `bookmark.created`, and rejects duplicates with `409 Conflict`.
  - CERT-In advisory bookmark creation, archive sets `archived_at` (`bookmark.archived`), restore clears `archived_at` (`bookmark.restored`), provenance snapshots stay immutable.
  - RBAC/CSRF/spoof/delete guards: viewer `403` on POST/DELETE, missing CSRF `403`, extra field `title_snapshot` rejected (`422`), `DELETE` returns `204` and emits `bookmark.deleted`.
- **`frontend/tests/BookmarksView.test.tsx` (`3` tests):**
  - Unauthenticated sign-in prompt.
  - Safe provenance link (`rel="noopener noreferrer"`), honest `Published: Not provided`, `source removed (snapshot kept)` badge, `#zeroday` tag, `tlp_amber` badge, CSRF header on `PATCH` archive.
  - Viewer hides Edit/Archive/Delete controls; `QuickBookmarkButton` handles `201` → `Bookmarked` and `409` → `Already bookmarked`.
- **Updated existing tests:** `test_database.py`, `test_system_schema.py`, `test_dashboard_and_settings.py`, `DashboardView.test.tsx`.

## Live Neon `m02-test` Verification
- **Safety Pre-check:** `git check-ignore -v backend/.env.neon-test` (`.gitignore:3:.env.*`), mode `600`, `postgresql+psycopg://`, non-pooled host, `neondb / neondb_owner` (no secrets or endpoint hostname logged).
- **Server:** `PostgreSQL 18.7 (fc890652) on aarch64-unknown-linux-gnu`
- **Round-Trip:** `20261219_0012` → `upgrade head` (`20261219_0013`) → `downgrade 20261219_0012` → `upgrade head` (`20261219_0013 (head)`) — all `EXIT=0`.
- **Live Inspection:**
  - `TABLE_COUNT: 18`
  - `BM_RLS_FLAGS: (True, True)`
  - `BM_POLICIES: [('intelligence_bookmarks_tenant_isolation', 'ALL')]`
  - `BM_CHECKS`: `9` short-named `ck_intelligence_bookmarks_*` constraints (including `target_type_integrity`).
  - `BM_INDEXES`: `7` indexes including `uq_intel_bookmarks_org_item` & `uq_intel_bookmarks_org_certin`.

## Inherited Open Items
- `NOBYPASSRLS` runtime role & 2-org RLS query isolation probe: **`BLOCKED`** on Neon `neondb_owner` (`rolbypassrls=True`).
- Live `pg_dump` / `pg_restore`: **`NOT RUN`** (local PG client binaries absent).
- Dev-only npm audit findings `DEP-001`–`DEP-003` (`@vitest/mocker`, `vitest`, `tinypool`): **`OPEN`** (`npm audit fix --force` not run).
