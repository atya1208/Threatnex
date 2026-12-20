# M15 — Intelligence Search Engine Change Log

## `2026-12-19` — Initial M15 Implementation (`feat/m15-intelligence-search`)
- Added migration `backend/alembic/versions/20261219_0010_intelligence_search.py` (`ix_intelligence_items_fts`, `ix_certin_advisories_fts`, org-private `saved_searches` with `ENABLE`+`FORCE ROW LEVEL SECURITY` and `saved_searches_tenant_isolation`).
- Added `SavedSearch` ORM model in `backend/app/db/models.py` and exported in `backend/app/db/__init__.py`.
- Added `backend/app/modules/search/{__init__.py, schemas.py, query.py, service.py, router.py}` and mounted in `backend/app/api/v1/router.py`.
- Added `frontend/src/features/search/SearchView.tsx` with safe React `<mark>` highlighting and wired protected route `#/search` in `frontend/src/app/App.tsx`.
- Added `backend/tests/test_search.py` and `frontend/tests/SearchView.test.tsx`; updated `test_database.py`, `test_system_schema.py`, and `test_dashboard_and_settings.py`.
- Verified live Neon `m02-test` Alembic round-trip `0009 → 0010 → 0009 → 0010` (`EXIT=0`), GIN FTS indexes, `saved_searches` RLS/policy, and read-only `websearch_to_tsquery` smoke queries.
