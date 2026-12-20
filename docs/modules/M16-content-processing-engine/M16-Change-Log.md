# THREATNEX — M16 Content Processing Engine Change Log

## `feat/m16-content-processing` (from `feat/m15-intelligence-search` @ `20f79a4`)

### Added
- `backend/alembic/versions/20261219_0011_content_processing.py` — 9 derived columns, 3 check constraints, and 2 indexes on `intelligence_items`; new `content_processing_runs` table with 6 check constraints, 2 indexes, and `ENABLE` + `FORCE ROW LEVEL SECURITY` (4 hybrid policies).
- `backend/app/modules/processing/__init__.py`
- `backend/app/modules/processing/normalizer.py` — Pure deterministic offline normalizer (`PROCESSOR_VERSION = "m16.1"`), refang IOC/CVE/MITRE extractor, SHA-256 `normalized_fingerprint`.
- `backend/app/modules/processing/schemas.py` — Strict Pydantic v2 schemas (`extra="forbid"`, `max_length=20000` preview cap).
- `backend/app/modules/processing/service.py` — `apply_processing_to_item` (immutable provenance, CVE merge) and `run_batch_processing` with `processing.run_completed` audit event.
- `backend/app/modules/processing/router.py` — `/api/v1/processing/{preview,run,items,items/{id},runs}` with CSRF, RBAC, hybrid scoping, and `processing.item_processed` audit event.
- `backend/tests/test_processing.py` — 6 backend tests covering normalization, defanged extraction, provenance immutability, batch idempotency, M12 ingest auto-hook, and RBAC/CSRF/shared guards.
- `frontend/src/features/processing/ProcessingView.tsx` — Protected route `#/processing` with status cards, viewer-safe batch buttons, dry-run preview form, provenance vs non-clickable defanged IOC badges, and run history table.
- `frontend/tests/ProcessingView.test.tsx` — 3 Vitest tests covering sign-in gate, defanged plain-text IOC rendering (no `<a>` wrapping IOCs), viewer restrictions, and CSRF dry-run preview.
- `docs/modules/M16-content-processing-engine/` (`M16-Architecture.md`, `M16-Testing-Report.md`, `M16-Change-Log.md`, `M16-Learning-Notes-Hinglish.md`).

### Changed
- `backend/app/db/models.py` & `backend/app/db/__init__.py` — Added M16 derived columns/checks/indexes on `IntelligenceItem`; added and exported `ContentProcessingRun`.
- `backend/app/modules/feeds/service.py` — Hooked `process_content` on M12 ingestion (marks `processing_status='failed'` on error without dropping raw items).
- `backend/app/api/v1/router.py` — Mounted `processing_router`.
- `backend/app/modules/dashboard/router.py` & `frontend/src/features/dashboard/DashboardView.tsx` — Added `processed_intel_items` and `pending_processing_items` KPIs.
- `frontend/src/app/App.tsx` — Wired protected route `#/processing`, updated nav pill to `M01–M16` and footer note to `M17+` paused.
- `backend/tests/test_database.py`, `backend/tests/test_system_schema.py`, `backend/tests/test_dashboard_and_settings.py`, `frontend/tests/DashboardView.test.tsx` — Updated for `20261219_0011`, `11` revisions, `14` ORM tables, and 2 new dashboard KPIs.
- `docs/ROADMAP-STATUS.md` — Marked M16 `COMPLETE`, updated branch header and first incomplete module to `M17 — Deduplication & Correlation`.

### Fixed During QA
- Wrapped 2 lines flagged by `ruff format` in `normalizer.py` and `service.py`.
- Fixed test mock `resolver` lambda signature in `test_processing.py` (`(_host, _port)`).

### Notes
- `main` remains untouched at `7975d7a`. Zero secrets, `.env*`, `.venv`, `node_modules`, or `frontend/dist/` staged.
