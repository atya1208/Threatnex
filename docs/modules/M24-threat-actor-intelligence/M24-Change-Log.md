# THREATNEX — M24 Change Log

## `feat/m24-threat-actor-intelligence` (stacked on `feat/m23-reputation-risk-assessment` @ `cf86084`)

### Added
- `backend/alembic/versions/20261219_0019_threat_actor_intelligence.py` — hybrid `threat_actors` and `threat_actor_evidence` tables with short-named `ck_*` checks, partial unique slug indexes, lookup indexes, and `ENABLE` + `FORCE ROW LEVEL SECURITY` (`4` policies each).
- `backend/app/modules/threat_actors/{__init__.py, schemas.py, service.py, router.py}` — full Threat Actor CRUD, slug normalization, MITRE ATT&CK validation, provenance-backed evidence linking with M09 static SSRF guard and strict no-leak org scoping.
- `frontend/src/features/threat-actors/ThreatActorsView.tsx` — `#/threat-actors` workbench with KPIs, filters, viewer-hidden create/evidence forms, Adversary Directory, and Attribution Evidence Ledger.
- `backend/tests/test_threat_actors.py` (`4` tests) and `frontend/tests/ThreatActorsView.test.tsx` (`3` Vitest tests).
- `docs/modules/M24-threat-actor-intelligence/{M24-Architecture.md, M24-Testing-Report.md, M24-Change-Log.md, M24-Learning-Notes-Hinglish.md}`.

### Changed
- `backend/app/db/models.py` & `backend/app/db/__init__.py` — added and exported `ThreatActor` and `ThreatActorEvidence`.
- `backend/app/api/v1/router.py` — mounted `threat_actors_router`.
- `backend/app/modules/dashboard/router.py` & `frontend/src/features/dashboard/DashboardView.tsx` — added `total_threat_actors` and `active_threat_actors` KPIs.
- `frontend/src/app/App.tsx` — added `#/threat-actors` protected route, updated pill to `Phase 3 Active · M01–M24 (v0.2.2)`, and footer noting `M25+` paused.
- `backend/tests/{test_database.py, test_system_schema.py, test_dashboard_and_settings.py}` & `frontend/tests/DashboardView.test.tsx` — updated for head `20261219_0019` (`19` revisions, `27` tables) and new KPIs.
- `docs/ROADMAP-STATUS.md` — recorded M24 as `COMPLETE` and advanced next module to `M25 (Malware Profiles)`.
