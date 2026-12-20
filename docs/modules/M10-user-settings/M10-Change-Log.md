# M10 — User Settings Change Log

## `2026-12-19` — Initial M10 Implementation (`feat/m06-m10-dashboard-and-settings`)
- Added Alembic migration `backend/alembic/versions/20261219_0004_user_settings.py` with `ENABLE`+`FORCE ROW LEVEL SECURITY` and `user_settings_tenant_isolation` policy.
- Added `UserSettings` ORM model in `backend/app/db/models.py` and exported in `backend/app/db/__init__.py`.
- Added `backend/app/modules/settings/{__init__.py, schemas.py, router.py}` (`GET/PATCH /api/v1/settings/me`).
- Mounted settings router in `backend/app/api/v1/router.py`.
- Added `frontend/src/features/settings/SettingsView.tsx`, wired protected route `#/settings` and live `data-density` state in `frontend/src/app/App.tsx`, and added compact/checkbox styles in `frontend/src/styles/base.css`.
- Added backend/frontend unit tests (`test_dashboard_and_settings.py`, `SettingsView.test.tsx`) and updated `test_database.py` + `test_system_schema.py`.
