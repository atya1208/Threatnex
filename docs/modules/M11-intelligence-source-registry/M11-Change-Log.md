# M11 — Intelligence Source Registry Change Log

## `2026-12-19` — Initial M11 Implementation (`feat/m11-source-registry`)
- Added opt-in `resolve_dns: bool = True` to `validate_outbound_url()` in `backend/app/modules/security/ssrf.py`.
- Added `ACTOR_ROLE_GUC` (`app.current_user_role`) and optional `actor_role` param to `backend/app/db/rls.py`.
- Added Alembic migration `backend/alembic/versions/20261219_0006_intelligence_sources.py` with partial unique indexes, `7` `ck_*` constraints, `ENABLE`+`FORCE ROW LEVEL SECURITY`, and `4` hybrid shared/org-scoped policies.
- Added `IntelligenceSource` ORM model in `backend/app/db/models.py` and exported in `backend/app/db/__init__.py`.
- Added `backend/app/modules/sources/{__init__.py, presets.py, schemas.py, router.py}` and mounted in `backend/app/api/v1/router.py`.
- Added `total_sources` and `enabled_sources` to `backend/app/modules/dashboard/router.py` and `frontend/src/features/dashboard/DashboardView.tsx`.
- Added `frontend/src/features/sources/SourcesView.tsx` and wired protected route `#/sources` in `frontend/src/app/App.tsx`.
- Added `backend/tests/test_sources.py` and `frontend/tests/SourcesView.test.tsx`; updated `test_database.py`, `test_system_schema.py`, `test_rbac_rls.py`, `test_dashboard_and_settings.py`, and `DashboardView.test.tsx`.
- Verified live Neon `m02-test` Alembic round-trip `0005 → 0006 → 0005 → 0006` (`EXIT=0`), RLS flags, policies, constraints, and partial unique indexes.
