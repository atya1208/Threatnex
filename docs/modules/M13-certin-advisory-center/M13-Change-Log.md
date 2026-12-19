# M13 — CERT-In Advisory Center Change Log

## `2026-12-19` — Initial M13 Implementation (`feat/m13-certin-advisory-center`)
- Corrected Phase 2 module naming in `docs/ROADMAP-STATUS.md` and `frontend/src/app/App.tsx` per `THREATNEX_Complete_Product_Roadmap_v1.0.docx` (`M13` = CERT-In Advisory Center, `M14` = Global Intelligence Feed, `M15` = Intelligence Search Engine, `M16` = Content Processing Engine, `M17` = Deduplication & Correlation, `M18` = Intelligence Bookmark & Archive).
- Added migration `backend/alembic/versions/20261219_0008_certin_advisories.py` (`certin_advisories`, `7` `ck_*` constraints, partial unique indexes per scope, `ENABLE`+`FORCE ROW LEVEL SECURITY`, `4` hybrid policies).
- Added `CertInAdvisory` ORM model in `backend/app/db/models.py` and exported in `backend/app/db/__init__.py`.
- Added `backend/app/modules/certin/{__init__.py, parser.py, schemas.py, service.py, router.py}` and mounted in `backend/app/api/v1/router.py`.
- Extended `GET /api/v1/dashboard/summary` and `DashboardView.tsx` with `total_certin_advisories` and `critical_high_certin_advisories`.
- Added `frontend/src/features/certin/CertInView.tsx` and wired protected route `#/certin` in `frontend/src/app/App.tsx`.
- Added `backend/tests/test_certin.py` and `frontend/tests/CertInView.test.tsx`; updated `test_database.py`, `test_system_schema.py`, `test_dashboard_and_settings.py`, and `DashboardView.test.tsx`.
- Verified live Neon `m02-test` Alembic round-trip `0007 → 0008 → 0007 → 0008` (`EXIT=0`), RLS flags, policies, constraints, and partial unique indexes.
