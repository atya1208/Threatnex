# M14 — Global Intelligence Feed Change Log

## `2026-12-19` — Initial M14 Implementation (`feat/m14-global-intelligence-feed`)
- Added Alembic migration `backend/alembic/versions/20261219_0009_global_feed_metadata.py` extending `intelligence_items` with `region`, `category`, `threat_type`, `severity_hint`, `cve_ids`, and `triage_status`, plus `5` `ck_*` constraints and `5` indexes while preserving existing RLS.
- Updated `IntelligenceItem` in `backend/app/db/models.py`.
- Added `backend/app/modules/global_feed/{__init__.py, classifier.py, freshness.py, schemas.py, router.py}` and mounted in `backend/app/api/v1/router.py`.
- Hooked `classifier.py` into M12 `backend/app/modules/feeds/service.py`.
- Extended `GET /api/v1/dashboard/summary` and `DashboardView.tsx` with `global_feed_items` and `stale_sources`.
- Added `frontend/src/features/global-feed/GlobalFeedView.tsx` and wired protected route `#/global-feed` in `frontend/src/app/App.tsx`.
- Added `backend/tests/test_global_feed.py` and `frontend/tests/GlobalFeedView.test.tsx`; updated `test_database.py`, `test_system_schema.py`, `test_dashboard_and_settings.py`, and `DashboardView.test.tsx`.
- Verified live Neon `m02-test` Alembic round-trip `0008 → 0009 → 0008 → 0009` (`EXIT=0`), new columns, `10` check constraints, `11` indexes, and intact `ENABLE`+`FORCE RLS`.
