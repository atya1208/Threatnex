# M07 — Analyst Workspace Change Log

## `2026-12-19` — Initial M07 Implementation (`feat/m07-analyst-workspace`)
- Added migration `backend/alembic/versions/20261219_0005_analyst_workspace.py` (`analyst_tasks`, `analyst_notes`, check constraints, indexes, `ENABLE`+`FORCE ROW LEVEL SECURITY`, tenant isolation policies).
- Added `AnalystTask` and `AnalystNote` ORM models in `backend/app/db/models.py` and exported in `backend/app/db/__init__.py`.
- Added `backend/app/modules/workspace/{__init__.py, schemas.py, router.py}` with CSRF-protected CRUD APIs and redacted audit events; mounted in `backend/app/api/v1/router.py`.
- Added `"DELETE"` to CORS `allow_methods` in `backend/app/main.py`.
- Extended `GET /api/v1/dashboard/summary` and `DashboardView.tsx` with `open_tasks`, `high_priority_tasks`, and `total_notes`.
- Added `frontend/src/features/workspace/WorkspaceView.tsx`, wired protected route `#/workspace` in `frontend/src/app/App.tsx`, and added filter/epistemic badge styles in `frontend/src/styles/base.css`.
- Added `backend/tests/test_workspace.py` and `frontend/tests/WorkspaceView.test.tsx`; updated `test_database.py`, `test_system_schema.py`, `test_dashboard_and_settings.py`, and `DashboardView.test.tsx`.
- Verified live Neon `m02-test` Alembic round-trip `0003 → 0005 → 0003 → 0005` (`EXIT=0`), `ENABLE`+`FORCE RLS`, policies, and check constraints.
