# P3 — Threat Hunting Room Change Log

- **Migration:** Added `backend/alembic/versions/20261219_0025_threat_hunting_room.py` (`intelligence_bookmarks` +5 preservation cols; 6 new `FORCE RLS` tables: `hunt_cases`, `hunt_nodes`, `hunt_edges`, `hunt_evidence`, `hunt_timeline_events`, `retention_policies`).
- **ORM Models & Exports:** Extended `IntelligenceBookmark` and added 6 new models in `backend/app/db/models.py` and `backend/app/db/__init__.py`.
- **Backend Module:** Added `backend/app/modules/hunting/{__init__.py, schemas.py, pivots.py, retention.py, service.py, router.py}` and mounted under `/api/v1/hunting` in `backend/app/api/v1/router.py`.
- **Integrations:** Added `hunt_case` context bridge in `backend/app/modules/reports/autopopulate.py`; added `total_hunt_cases` and `active_hunt_cases` KPIs in `backend/app/modules/dashboard/router.py` and `DashboardView.tsx`.
- **Frontend UI:** Added `frontend/src/features/hunting/{HuntGraphCanvas.tsx, HuntingRoomView.tsx}`, wired lazy route `#/hunting-room` under `Hunting` nav group in `App.tsx`, added `p3-hunting` manual chunk in `vite.config.ts`, and added `Open in Hunting Room` buttons to `IocManagerView`, `ThreatActorsView`, `MalwareView`, `CampaignsView`, `VulnerabilitiesView`, and `CertInView`.
- **Tests:** Added `backend/tests/test_hunting.py` and `frontend/tests/HuntingRoomView.test.tsx`; updated `test_database.py`, `test_system_schema.py`, `test_dashboard_and_settings.py`, and `DashboardView.test.tsx`.
- **Docs:** Added `docs/modules/P3-threat-hunting-room/` and updated `docs/ROADMAP-STATUS.md`.
