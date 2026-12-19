# M12 — Threat Intelligence Feed Engine Change Log

## `2026-12-19` — Initial M12 Implementation (`feat/m12-feed-engine`)
- Promoted `httpx>=0.28.0` from `dev` to main `dependencies` in `backend/pyproject.toml` and updated `backend/uv.lock`.
- Added migration `backend/alembic/versions/20261219_0007_feed_ingestion.py` (`intelligence_items`, `feed_fetch_runs`, check constraints, indexes, `ENABLE`+`FORCE ROW LEVEL SECURITY`, `8` hybrid policies).
- Added `IntelligenceItem` and `FeedFetchRun` ORM models in `backend/app/db/models.py` and exported in `backend/app/db/__init__.py`.
- Added `backend/app/modules/feeds/{__init__.py, schemas.py, parsers.py, fetcher.py, service.py, router.py}` and mounted in `backend/app/api/v1/router.py`.
- Added `total_intel_items` and `failing_sources` to `backend/app/modules/dashboard/router.py` and `frontend/src/features/dashboard/DashboardView.tsx`.
- Added `frontend/src/features/feeds/FeedsView.tsx` and wired protected route `#/feeds` in `frontend/src/app/App.tsx`.
- Added `backend/tests/test_feeds.py` and `frontend/tests/FeedsView.test.tsx`; updated `test_database.py`, `test_system_schema.py`, `test_dashboard_and_settings.py`, and `DashboardView.test.tsx`.
- Verified live Neon `m02-test` Alembic round-trip `0006 → 0007 → 0006 → 0007` (`EXIT=0`), RLS flags, policies, constraints, and indexes.
