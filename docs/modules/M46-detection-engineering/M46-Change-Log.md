# M46 — Detection Engineering Workbench: Change Log

## `2026-12-20` — Initial M46 Implementation (`feat/m46-detection-rules-workbench`)
- Added `backend/alembic/versions/20261219_0033_detection_rules.py` (`TABLE_COUNT: 57 -> 58`) creating `detection_rules` with strict org-private `FORCE RLS`.
- Added `DetectionRule` in `backend/app/db/models.py` and exported in `backend/app/db/__init__.py`.
- Added `backend/app/modules/detections/` (`validator.py`, `schemas.py`, `router.py`), mounted at `/api/v1/detections`.
- Added `total_detection_rules` KPI in `backend/app/modules/dashboard/router.py` and `frontend/src/features/dashboard/DashboardView.tsx`.
- Added `frontend/src/features/detections/DetectionsView.tsx`, `#/detections` route in `App.tsx`, and `p6-detections` chunk in `vite.config.ts`.
- Added `backend/tests/test_detections.py` and `frontend/tests/DetectionsView.test.tsx`; updated regression suites for head `20261219_0033` (`33` revisions, `58` tables).
