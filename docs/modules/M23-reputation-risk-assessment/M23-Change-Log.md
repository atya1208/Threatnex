# THREATNEX — M23 Change Log

## `feat/m23-reputation-risk-assessment` (stacked on `feat/m22-ioc-enrichment` @ `0c6f465`)

### Added
- `backend/alembic/versions/20261219_0018_reputation_risk_assessment.py` — org-private `ioc_reputation_results` and `ioc_risk_assessments` tables with short-named `ck_*` checks, lookup indexes, and `ENABLE` + `FORCE ROW LEVEL SECURITY`.
- `backend/app/modules/risk_assessment/{__init__.py, engine.py, schemas.py, service.py, router.py}` — deterministic explainable offline risk engine (`m23.1`), reputation recording (M09 static SSRF guard on `source_reference_url`), and `/api/v1/risk-assessment/*` endpoints.
- `frontend/src/features/risk-assessment/RiskAssessmentView.tsx` — `#/risk-assessment` workbench with risk distribution cards, IOC selector, viewer-hidden evaluate & reputation forms, Evidence Signals breakdown, Data Limitations banner, and Reputation History.
- `backend/tests/test_risk_assessment.py` (`5` tests) and `frontend/tests/RiskAssessmentView.test.tsx` (`3` Vitest tests).
- `docs/modules/M23-reputation-risk-assessment/{M23-Architecture.md, M23-Testing-Report.md, M23-Change-Log.md, M23-Learning-Notes-Hinglish.md}`.

### Changed
- `backend/app/db/models.py` & `backend/app/db/__init__.py` — added and exported `IOCReputationResult` and `IOCRiskAssessment`.
- `backend/app/api/v1/router.py` — mounted `risk_assessment_router`.
- `backend/app/modules/dashboard/router.py` & `frontend/src/features/dashboard/DashboardView.tsx` — added `high_risk_iocs` and `unknown_risk_iocs` KPIs.
- `frontend/src/features/iocs/IocManagerView.tsx` & `frontend/src/features/enrichment/EnrichmentView.tsx` — added `Assess Risk` shortcut to `#/risk-assessment?ioc=<id>`.
- `frontend/src/app/App.tsx` — added `#/risk-assessment` protected route, updated pill to `Phase 3 Active · M01–M23 (v0.2.2)`, and footer noting `M24+` paused.
- `backend/tests/{test_database.py, test_system_schema.py, test_dashboard_and_settings.py}` & `frontend/tests/DashboardView.test.tsx` — updated for head `20261219_0018` (`18` revisions, `25` tables) and new KPIs.
- `docs/ROADMAP-STATUS.md` — recorded M23 as `COMPLETE` and advanced next module to `M24 (Threat Actor Profiles)`.
