# THREATNEX — M18 Intelligence Bookmark & Archive Change Log

## `feat/m18-bookmark-archive` (from `feat/m17-deduplication-correlation` @ `7ae542a`)

### Added
- `backend/alembic/versions/20261219_0013_intelligence_bookmarks.py` — Strictly org-private `intelligence_bookmarks` table with immutable provenance snapshots, `ON DELETE SET NULL` target FKs, 9 short-named `ck_*` constraints, partial unique indexes `uq_intel_bookmarks_org_item` & `uq_intel_bookmarks_org_certin`, 4 lookup indexes, and `ENABLE` + `FORCE ROW LEVEL SECURITY` (`intelligence_bookmarks_tenant_isolation`).
- `backend/app/modules/bookmarks/__init__.py`
- `backend/app/modules/bookmarks/schemas.py` — `normalize_tags` and strict `extra="forbid"` Pydantic v2 schemas.
- `backend/app/modules/bookmarks/service.py` — `create_bookmark`, `update_bookmark` (provenance immutable, archive timestamps, audit events), `compute_facets`.
- `backend/app/modules/bookmarks/router.py` — `/api/v1/bookmarks` (`GET /`, `GET /{id}`, `POST /`, `PATCH /{id}`, `DELETE /{id}`).
- `backend/tests/test_bookmarks.py` — 4 backend tests covering tag normalization, provenance snapshots, duplicate `409`, CERT-In bookmark archive/restore, RBAC/CSRF/spoof `422`, and `DELETE` audit.
- `frontend/src/features/bookmarks/QuickBookmarkButton.tsx` — Reusable CSRF-protected button handling `201` & `409`, hidden for viewers.
- `frontend/src/features/bookmarks/BookmarksView.tsx` — Protected route `#/bookmarks` with Active/Archived/All tabs, KPIs, filters, safe external links, `source removed (snapshot kept)` badge, and inline Edit/Archive/Restore/Delete controls.
- `frontend/tests/BookmarksView.test.tsx` — 3 Vitest tests covering sign-in gate, safe snapshot rendering, CSRF archive PATCH, viewer restrictions, and `QuickBookmarkButton`.
- `docs/modules/M18-intelligence-bookmark-archive/` (`M18-Architecture.md`, `M18-Testing-Report.md`, `M18-Change-Log.md`, `M18-Learning-Notes-Hinglish.md`).

### Changed
- `backend/app/db/models.py` & `backend/app/db/__init__.py` — Added and exported `IntelligenceBookmark`.
- `backend/app/api/v1/router.py` — Mounted `bookmarks_router`.
- `backend/app/modules/dashboard/router.py` & `frontend/src/features/dashboard/DashboardView.tsx` — Added `total_bookmarks` and `archived_bookmarks` KPIs.
- `frontend/src/features/search/SearchView.tsx`, `GlobalFeedView.tsx`, `CertInView.tsx` — Added `<QuickBookmarkButton />` to result/item/advisory cards (hidden for viewers).
- `frontend/src/app/App.tsx` — Wired protected route `#/bookmarks`, updated sidebar pill to `Phase 2 Complete · M01–M18` and footer note to `Phase 3 (M19+) remains paused`.
- `backend/tests/test_database.py`, `backend/tests/test_system_schema.py`, `backend/tests/test_dashboard_and_settings.py`, `frontend/tests/DashboardView.test.tsx` — Updated for `20261219_0013`, `13` revisions, `17` ORM tables, and 2 new dashboard KPIs.
- `docs/ROADMAP-STATUS.md` — Marked M18 `COMPLETE`, updated branch header, first incomplete module to `Phase 3 — M19`, and added **Phase 2 (M11–M18) Exit-Criteria Verification Summary**.

### Fixed During QA
- Wrapped 2 E501 lines (`101 > 100`) on `classification IN (...)` in `20261219_0013_intelligence_bookmarks.py` and `models.py`.
- Updated `BookmarksView.test.tsx` `tlp_amber` assertion to account for both the filter `<option>` and badge `<span>`.

### Notes
- `main` remains untouched at `7975d7a`. Zero secrets, `.env*`, `.venv`, `node_modules`, or `frontend/dist/` staged.
