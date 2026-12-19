# THREATNEX — M19 IOC Manager Change Log

## `feat/m19-ioc-manager` (from `feat/m18-bookmark-archive` @ `8a9f081`)

### Added
- `backend/alembic/versions/20261219_0014_ioc_manager.py` — Strictly org-private `iocs` table with 11 short-named `ck_*` constraints, unique index `uq_iocs_org_type_normalized`, 5 lookup indexes, and `ENABLE` + `FORCE ROW LEVEL SECURITY` (`iocs_tenant_isolation`).
- `backend/app/modules/iocs/__init__.py`
- `backend/app/modules/iocs/validator.py` — Pure offline refanger/validator/normalizer/defanger for 8 IOC types plus `neutralize_csv_cell` formula-injection guard.
- `backend/app/modules/iocs/schemas.py` — Strict `extra="forbid"` Pydantic v2 schemas (keeping indicator values immutable on `PATCH`).
- `backend/app/modules/iocs/service.py` — `create_or_merge_ioc` (`409` vs `merge_sighting`), M09 static SSRF check (`resolve_dns=False`), `update_ioc`, `compute_ioc_facets`, and defanged `render_iocs_csv`.
- `backend/app/modules/iocs/router.py` — `/api/v1/iocs` (`GET /export`, `GET /`, `GET /{id}`, `POST /`, `PATCH /{id}`, `DELETE /{id}`).
- `backend/tests/test_iocs.py` — 22 test cases covering all 8 IOC types, invalid rejections, `409` vs `merge_sighting`, CSV formula-injection neutralization, RBAC/CSRF/SSRF, and immutable `PATCH`.
- `frontend/src/features/iocs/IocManagerView.tsx` — Protected route `#/iocs` with KPI cards, type chips, filters, Create IOC form, Copy Defanged button, Defanged CSV Export, non-clickable `defanged_value` rendering, safe `Reference` links, and viewer-hidden mutating controls.
- `frontend/tests/IocManagerView.test.tsx` — 3 Vitest tests covering sign-in gate, non-clickable defanged IOC rendering, CSRF `POST`, and viewer restrictions.
- `docs/modules/M19-ioc-manager/` (`M19-Architecture.md`, `M19-Testing-Report.md`, `M19-Change-Log.md`, `M19-Learning-Notes-Hinglish.md`).

### Changed
- `backend/app/db/models.py` & `backend/app/db/__init__.py` — Added and exported `IOC` model.
- `backend/app/api/v1/router.py` — Mounted `iocs_router`.
- `backend/app/modules/dashboard/router.py` & `frontend/src/features/dashboard/DashboardView.tsx` — Added `total_iocs` and `high_critical_iocs` KPIs.
- `frontend/src/app/App.tsx` — Wired protected route `#/iocs`, updated sidebar pill to `Phase 3 Active · M01–M19` and footer note to `M20+` paused.
- `backend/tests/test_database.py`, `backend/tests/test_system_schema.py`, `backend/tests/test_dashboard_and_settings.py`, `frontend/tests/DashboardView.test.tsx` — Updated for `20261219_0014`, `14` revisions, `18` ORM tables, and 2 new dashboard KPIs.
- `docs/ROADMAP-STATUS.md` — Updated branch header, first incomplete module to `M20`, and added Phase 3 table with M19 `COMPLETE`.

### Fixed During QA
- Checked control chars on `raw_value` **before** `.strip()` in `validator.py` after `test_validator_rejects_invalid_iocs[ipv4-1.2.3.4\n]` caught trailing `\n` being stripped early.
- Ran `ruff check --fix` (`I001` import sorting for `IOC`) and `ruff format`.

### Notes
- `main` remains untouched at `7975d7a`. Zero secrets, `.env*`, `.venv`, `node_modules`, or `frontend/dist/` staged.
