# M06 — Analyst Dashboard Change Log

## `2026-12-19` — Initial M06 Implementation (`feat/m06-m10-dashboard-and-settings`)
- Added `backend/app/modules/dashboard/__init__.py` and `router.py` (`GET /api/v1/dashboard/summary`).
- Mounted dashboard router in `backend/app/api/v1/router.py`.
- Added `frontend/src/features/dashboard/DashboardView.tsx` and wired protected route `#/dashboard` into `frontend/src/app/App.tsx`.
- Added backend unit tests in `backend/tests/test_dashboard_and_settings.py` and frontend tests in `frontend/tests/DashboardView.test.tsx`.
- Updated `backend/tests/test_database.py` and `backend/tests/test_system_schema.py` for migration head `20261219_0004` and `user_settings`.
