# THREATNEX — M20 Bulk IOC Import Change Log

## `feat/m20-bulk-ioc-import` (from `feat/m19-ioc-manager` @ `3194561`)

### Added
- `backend/alembic/versions/20261219_0015_bulk_ioc_import.py` — Strictly org-private `ioc_import_batches` (`16` short-named `ck_*` constraints) and `ioc_import_items` (`2` short-named `ck_*` constraints), both with `ENABLE` + `FORCE ROW LEVEL SECURITY` (`FOR ALL`).
- `backend/app/modules/ioc_imports/__init__.py`
- `backend/app/modules/ioc_imports/parser.py` — Zero-extra-dependency TXT/CSV parser (`MAX_BATCH_ROWS = 500`, `MAX_PAYLOAD_BYTES = 512 KiB`) with `infer_ioc_type` reusing M19 `validator.py`.
- `backend/app/modules/ioc_imports/schemas.py` — Strict `extra="forbid"` Pydantic v2 schemas.
- `backend/app/modules/ioc_imports/service.py` — Stateless `preview_bulk_import`, transactional `execute_bulk_import` (intra-batch dedup, invalid-row isolation, `ioc_import.batch_completed` audit), and formula-safe defanged `render_batch_items_csv`.
- `backend/app/modules/ioc_imports/router.py` — `/api/v1/ioc-imports` (`POST /preview`, `POST /batches`, `GET /batches`, `GET /batches/{batch_id}`, `GET /batches/{batch_id}/export`).
- `backend/tests/test_ioc_imports.py` — 5 backend tests covering inference, TXT/CSV parsing, 500/501 row bounds, `skip` vs `merge_sighting`, invalid isolation, CSV formula neutralization, and RBAC/CSRF/SSRF.
- `frontend/src/features/ioc-imports/BulkImportView.tsx` — Protected route `#/ioc-import` with client-side `File.text()` reader (`512 KiB` check), dry-run preview, Run Bulk Import (hidden for viewers), counter strip, filterable defanged results table, safe CSV export, and batch history.
- `frontend/tests/BulkImportView.test.tsx` — 3 Vitest tests covering sign-in gate, CSRF dry-run preview with non-clickable defanged rows, and viewer restrictions.
- `docs/modules/M20-bulk-ioc-import/` (`M20-Architecture.md`, `M20-Testing-Report.md`, `M20-Change-Log.md`, `M20-Learning-Notes-Hinglish.md`).

### Changed
- `backend/app/db/models.py` & `backend/app/db/__init__.py` — Added and exported `IOCImportBatch` and `IOCImportItem`.
- `backend/app/api/v1/router.py` — Mounted `ioc_imports_router`.
- `backend/app/modules/dashboard/router.py` & `frontend/src/features/dashboard/DashboardView.tsx` — Added `total_import_batches` KPI.
- `frontend/src/features/iocs/IocManagerView.tsx` — Added "Bulk Import" shortcut button routing to `#/ioc-import`.
- `frontend/src/app/App.tsx` — Wired protected route `#/ioc-import`, updated sidebar pill to `Phase 3 Active · M01–M20` and footer note to `M21+` paused.
- `backend/tests/test_database.py`, `backend/tests/test_system_schema.py`, `backend/tests/test_dashboard_and_settings.py`, `frontend/tests/DashboardView.test.tsx` — Updated for `20261219_0015`, `15` revisions, `20` ORM tables, and `total_import_batches`.
- `docs/ROADMAP-STATUS.md` — Marked M20 `COMPLETE`, updated branch header and first incomplete module to `M21`.

### Fixed During QA
- Wrapped docstring in `parser.py` flagged by Ruff `E501` (`104 > 100`).

### Notes
- `main` remains untouched at `7975d7a`. Zero new Python/npm dependencies added. Zero secrets, `.env*`, `.venv`, `node_modules`, or `frontend/dist/` staged.
