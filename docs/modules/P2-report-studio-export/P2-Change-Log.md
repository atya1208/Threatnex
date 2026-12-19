# P2 — Threat Report Studio & Export Engine: Change Log

## `2026-12-19` — P2 Complete (`feat/p2-report-studio-export`)

### Added
- Backend deps: `python-docx==1.2.0`, `reportlab==5.1.3` (locked in `backend/uv.lock`).
- `backend/alembic/versions/20261219_0024_report_studio.py` — 4 org-private `FORCE RLS` tables (`threat_reports`, `report_evidence_links`, `report_versions`, `report_export_jobs`).
- `backend/app/modules/reports/` (`__init__.py`, `templates.py`, `schemas.py`, `autopopulate.py`, `visuals.py`, `exporters.py`, `service.py`, `router.py`).
- `backend/tests/test_reports.py` — 16 templates, grounded auto-population, workflow/immutability/fork, SSRF, DOCX/PDF/HTML exporter checks, viewer export RBAC, CSRF.
- `frontend/src/features/reports/ReportsView.tsx` & `frontend/tests/ReportsView.test.tsx`.
- `docs/modules/P2-report-studio-export/` (`P2-Architecture.md`, `P2-Testing-Report.md`, `P2-Change-Log.md`, `P2-Learning-Notes-Hinglish.md`).

### Changed
- `backend/app/db/models.py`, `backend/app/db/__init__.py`, `backend/app/api/v1/router.py`, `backend/app/modules/dashboard/router.py`.
- `backend/tests/test_database.py`, `backend/tests/test_system_schema.py`, `backend/tests/test_dashboard_and_settings.py`, `frontend/tests/DashboardView.test.tsx`.
- `frontend/src/app/App.tsx`, `frontend/src/features/dashboard/DashboardView.tsx`, `frontend/vite.config.ts` (`p2-reports` chunk).
- Cross-module **"Draft Report"** escalation links on `IocManagerView`, `ThreatActorsView`, `MalwareView`, `CampaignsView`, `VulnerabilitiesView`, and `CertInView`.
- `docs/ROADMAP-STATUS.md` — recorded P2 (`M36` + `M37`, `20261219_0024`) complete and queued P3 (`M30–M35 -> 20261219_0025`).
