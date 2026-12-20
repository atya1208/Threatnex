# M29 — Threat Correlation Engine: Change Log

## `2026-12-19` — Initial M29 Implementation (`feat/m29-threat-correlation-engine`)

- **Database / Alembic:** Added `backend/alembic/versions/20261219_0029_threat_correlation_engine.py` (`TABLE_COUNT: 49 -> 51`) creating `entity_correlations` (`CK=13`, incl. `canonical_pair_order` & `ioc_never_shared`) and `entity_correlation_runs` (`CK=8`) with `ENABLE` + `FORCE ROW LEVEL SECURITY` (4 hybrid policies each), zero double-prefixed `ck_*` names, partial unique pair indexes, and lookup indexes.
- **ORM Models & Exports:** Added `EntityCorrelation` and `EntityCorrelationRun` to `backend/app/db/models.py` and exported them in `backend/app/db/__init__.py`.
- **Backend Module (`backend/app/modules/threat_correlation/`):**
  - `engine.py` (`DETECTOR_VERSION = "m29.1"`): Bucketed offline cross-entity correlation mirroring M24–M28 direct evidence (`0.85–0.95`) and derived overlaps (`shared_ioc`, `shared_cve`, `shared_intel_item`, `shared_certin_advisory`, `shared_mitre_overlap >= 2`) as `hypothesis` with explicit limitation text, strict cross-org isolation, canonical pair ordering, and bounded neighborhood BFS (`depth` `1|2`, `max_nodes <= 50`).
  - `service.py`: Idempotent upsert preserving `confirmed`/`dismissed` review state and `analyst_assessment` upgrade, manual linking w/ M09 static SSRF guard (`resolve_dns=False`), hybrid RBAC review mutation, and `escalate_correlation_to_hunt()` creating real `HuntCase` + 2 `HuntNode`s (mapping `mitre_technique` to `custom_artifact`) + `HuntEdge` + timeline event.
  - `router.py` (mounted at `/api/v1/threat-correlation` in `backend/app/api/v1/router.py`, `enforce_csrf=True` on all mutations): `POST /run`, `GET /runs`, `GET /neighborhood`, `GET ""`, `POST /manual`, `PATCH /{id}/review`, `POST /{id}/escalate-to-hunt`.
- **Dashboard Hook:** Added `total_entity_correlations` and `confirmed_entity_correlations` KPIs in `backend/app/modules/dashboard/router.py` and `frontend/src/features/dashboard/DashboardView.tsx`.
- **Frontend UI & Build:**
  - Added `frontend/src/features/threat-correlation/ThreatCorrelationView.tsx` (KPI strip, hypothesis banner, Correlation Ledger tab w/ filters, manual form, non-clickable defanged IOCs, Confirm/Dismiss & Escalate to Hunt; pure React SVG Neighborhood Explorer tab w/ solid direct vs dashed amber hypothesis edges & keyboard-accessible node list; viewer read-only mode).
  - Wired lazy route `#/threat-correlation` under `Analysis` group in `frontend/src/app/App.tsx` (automatically indexed in Ctrl+K `CommandPalette`) and updated footer to `P6.3 M38–M39 Optional AI next`.
  - Added `p6-correlation` manual chunk in `frontend/vite.config.ts` (`19.02 kB` / `5.42 kB` gzip).
- **Tests:** Added `backend/tests/test_threat_correlation.py` (`4` tests) and `frontend/tests/ThreatCorrelationView.test.tsx` (`2` tests); updated `test_database.py`, `test_system_schema.py`, `test_dashboard_and_settings.py`, and `DashboardView.test.tsx` for head `20261219_0029` (`29` revisions, `51` tables).
- **Bug fixes during QA:** Removed invalid `created_by_user_id` kwarg on `HuntCase` (uses `owner_user_id`), assigned explicit `uuid4()` IDs on `HuntCase`/`HuntNode` in `escalate_correlation_to_hunt()` for mock-session compatibility, and added `last_login_at: null` to `ThreatCorrelationView.test.tsx`.
