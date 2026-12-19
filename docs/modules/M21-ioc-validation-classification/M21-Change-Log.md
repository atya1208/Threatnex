# THREATNEX — M21 IOC Validation & Classification Change Log

## `feat/m21-ioc-validation-classification` (from `feat/m20-bulk-ioc-import` @ `03e0690`)

### Added
- `backend/alembic/versions/20261219_0016_ioc_validation_classification.py` — 7 derived classification columns, 2 short-named `ck_*` constraints, and 3 lookup indexes on `iocs` (RLS intact).
- `backend/app/modules/ioc_classification/__init__.py`
- `backend/app/modules/ioc_classification/engine.py` — 100% deterministic offline classifier (`CLASSIFIER_VERSION = "m21.1"`) for IPv4/IPv6, domains (entropy/punycode/DynDNS), URLs, hashes, and emails.
- `backend/app/modules/ioc_classification/schemas.py` — Strict `extra="forbid"` Pydantic v2 schemas (`1–100` inspect cap).
- `backend/app/modules/ioc_classification/service.py` — `apply_classification_to_ioc`, `reclassify_org_iocs` (`ioc_classification.reclassify_completed` audit), `compute_classification_summary`.
- `backend/app/modules/ioc_classification/router.py` — `/api/v1/ioc-classification` (`POST /inspect`, `POST /reclassify`, `GET /summary`).
- `backend/tests/test_ioc_classification.py` — 4 backend tests covering all classification rules, M19/M20 auto-classification hooks, 100/101 inspect cap, RBAC/CSRF, and reclassify audit.
- `frontend/src/features/ioc-classification/IocClassificationView.tsx` — Protected route `#/ioc-classification` with org summary, subtype/warning chips, viewer-hidden Reclassify button, and 1–100 indicator interactive offline workbench.
- `frontend/tests/IocClassificationView.test.tsx` — 3 Vitest tests covering sign-in gate, CSRF inspect with non-clickable defanged output, and viewer restrictions.
- `docs/modules/M21-ioc-validation-classification/` (`M21-Architecture.md`, `M21-Testing-Report.md`, `M21-Change-Log.md`, `M21-Learning-Notes-Hinglish.md`).

### Changed
- `backend/app/db/models.py` — Added 7 derived cols, 2 checks, and 3 indexes on `IOC`.
- `backend/app/modules/iocs/{service,schemas,router}.py` — Auto-classify on create and return classification fields in `IOCResponse`.
- `backend/app/modules/ioc_imports/service.py` — Auto-classify newly bulk-imported IOCs.
- `backend/app/api/v1/router.py` — Mounted `ioc_classification_router`.
- `backend/app/modules/dashboard/router.py` & `frontend/src/features/dashboard/DashboardView.tsx` — Added `warning_iocs` and `non_routable_iocs` KPIs.
- `frontend/src/features/iocs/IocManagerView.tsx` — Added "Validate & Classify" shortcut button and subtype/scope/warning badges.
- `frontend/src/app/App.tsx` — Wired protected route `#/ioc-classification`, updated sidebar pill to `Phase 3 Active · M01–M21` and footer note to `M22+` paused.
- `backend/tests/test_database.py`, `backend/tests/test_system_schema.py`, `backend/tests/test_dashboard_and_settings.py`, `frontend/tests/DashboardView.test.tsx` — Updated for `20261219_0016`, `16` revisions, and 2 new dashboard KPIs.
- `docs/ROADMAP-STATUS.md` — Updated branch header, first incomplete module to `M22 (IOC Enrichment Engine)`, and appended M21 `COMPLETE`.

### Fixed During QA
- Updated `warning_iocs`/`non_routable_iocs` mock values in `DashboardView.test.tsx` to unique integers (`17`/`19`) so existing `getByText("9")` assertion stayed unambiguous.
- Formatted 2 backend files with `ruff format`.

### Notes
- `main` remains untouched at `7975d7a`. Zero new dependencies, zero live DNS/RDAP/WHOIS lookups, zero secrets staged.
