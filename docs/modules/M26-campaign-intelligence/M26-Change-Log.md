# THREATNEX — M26 Change Log

## `feat/m26-campaign-intelligence` (stacked on `feat/m25-malware-intelligence` @ `76918ba`)

### Added
- `backend/alembic/versions/20261219_0021_campaign_intelligence.py` — hybrid `campaigns` and `campaign_links` tables with short-named `ck_*` checks (incl. `observed_window_valid`), partial unique slug indexes, timeline & FK lookup indexes, and `ENABLE` + `FORCE ROW LEVEL SECURITY` (`4` policies each).
- `backend/app/modules/campaigns/{__init__.py, schemas.py, service.py, router.py}` — full Campaign Intelligence CRUD, M24 helper reuse, CVE validation, chronological timeline ordering, and strict no-leak entity linking.
- `frontend/src/features/campaigns/CampaignsView.tsx` — `#/campaigns` workbench with KPIs, filters, viewer-hidden create/link forms, Campaign Directory, and Chronological Kill-Chain Timeline panel.
- `backend/tests/test_campaigns.py` (`3` tests) and `frontend/tests/CampaignsView.test.tsx` (`3` Vitest tests).
- `docs/modules/M26-campaign-intelligence/{M26-Architecture.md, M26-Testing-Report.md, M26-Change-Log.md, M26-Learning-Notes-Hinglish.md}`.

### Changed
- `backend/app/db/models.py` & `backend/app/db/__init__.py` — added and exported `Campaign` and `CampaignLink`.
- `backend/app/api/v1/router.py` — mounted `campaigns_router`.
- `backend/app/modules/dashboard/router.py` & `frontend/src/features/dashboard/DashboardView.tsx` — added `total_campaigns` and `active_campaigns` KPIs.
- `frontend/src/app/App.tsx` — added `#/campaigns` protected route, updated pill to `Phase 3 Active · M01–M26 (v0.2.2)`, and footer noting `M27+` paused.
- `backend/tests/{test_database.py, test_system_schema.py, test_dashboard_and_settings.py}` & `frontend/tests/DashboardView.test.tsx` — updated for head `20261219_0021` (`21` revisions, `31` tables) and new KPIs.
- `docs/ROADMAP-STATUS.md` — recorded M26 as `COMPLETE` and advanced next module to `M27 (Vulnerability Intelligence)`.
