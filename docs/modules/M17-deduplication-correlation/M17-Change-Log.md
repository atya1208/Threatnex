# THREATNEX — M17 Deduplication & Correlation Change Log

## `feat/m17-deduplication-correlation` (from `feat/m16-content-processing` @ `f40128d`)

### Added
- `backend/alembic/versions/20261219_0012_dedup_and_correlation.py` — `intelligence_correlations` and `correlation_runs` tables with short-named `ck_*` constraints, partial unique pair indexes (`uq_intel_corr_shared_pair`, `uq_intel_corr_org_pair`), and `ENABLE` + `FORCE ROW LEVEL SECURITY` (4 hybrid policies each).
- `backend/app/modules/correlation/__init__.py`
- `backend/app/modules/correlation/detector.py` — Bucketed deterministic deduplication & correlation engine (`DETECTOR_VERSION = "m17.1"`), canonical `left_item_id < right_item_id` ordering, cross-org isolation, transparent `match_reasons`.
- `backend/app/modules/correlation/schemas.py` — Strict Pydantic v2 schemas (`extra="forbid"`, `max_items` `1..500`).
- `backend/app/modules/correlation/service.py` — Idempotent `run_correlation_job` preserving analyst `confirmed`/`dismissed` review state and `epistemic_label`, emitting `correlation.run_completed`.
- `backend/app/modules/correlation/router.py` — `/api/v1/correlations` (`POST /run`, `GET /`, `GET /items/{item_id}`, `PATCH /{id}/review`, `GET /runs`) with CSRF, RBAC, and `correlation.reviewed` audit event.
- `backend/tests/test_correlation.py` — 4 backend tests covering detector precedence, cross-org isolation, idempotent review preservation, and RBAC/CSRF/audit guards.
- `frontend/src/features/correlation/CorrelationView.tsx` — Protected route `#/correlations` with summary cards, filters, side-by-side provenance cards, defanged non-clickable shared IOC badges, Confirm/Dismiss buttons, and runs table.
- `frontend/tests/CorrelationView.test.tsx` — 3 Vitest tests covering sign-in gate, defanged plain-text shared IOCs, CSRF review PATCH, and viewer restrictions.
- `docs/modules/M17-deduplication-correlation/` (`M17-Architecture.md`, `M17-Testing-Report.md`, `M17-Change-Log.md`, `M17-Learning-Notes-Hinglish.md`).

### Changed
- `backend/app/db/models.py` & `backend/app/db/__init__.py` — Added `Float` import, `IntelligenceCorrelation`, and `CorrelationRun` models and exports.
- `backend/app/api/v1/router.py` — Mounted `correlation_router`.
- `backend/app/modules/dashboard/router.py` & `frontend/src/features/dashboard/DashboardView.tsx` — Added `total_correlations` and `duplicate_links` KPIs.
- `frontend/src/app/App.tsx` — Wired protected route `#/correlations`, updated sidebar pill to `M01–M17` and footer note to `M18+` paused.
- `backend/tests/test_database.py`, `backend/tests/test_system_schema.py`, `backend/tests/test_dashboard_and_settings.py`, `frontend/tests/DashboardView.test.tsx` — Updated for `20261219_0012`, `12` revisions, `16` ORM tables, and 2 new dashboard KPIs.
- `docs/ROADMAP-STATUS.md` — Marked M17 `COMPLETE`, updated branch header and first incomplete module to `M18 — Intelligence Bookmark & Archive`.

### Fixed During QA
- Removed duplicate `"been"` entry in `_STOPWORDS` flagged by Ruff `B033` in `detector.py`, and ran `ruff format` on 4 files.
- Reverted an accidental duplicate-target edit in `models.py` before committing and re-applied cleanly with unique context.

### Notes
- `main` remains untouched at `7975d7a`. Zero secrets, `.env*`, `.venv`, `node_modules`, or `frontend/dist/` staged.
