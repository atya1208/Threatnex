# M28 — MITRE ATT&CK Explorer: Change Log

## `2026-12-19` — Initial M28 Implementation (`feat/m28-mitre-attack-explorer`)

- **Database / Alembic:** Added `backend/alembic/versions/20261219_0028_mitre_attack_explorer.py` (`TABLE_COUNT: 46 -> 49`) creating `mitre_tactics`, `mitre_techniques`, and `mitre_mappings` with `ENABLE` + `FORCE ROW LEVEL SECURITY` (4 hybrid policies each), short-named `ck_*` constraints (`DBL_CK=0`), partial unique catalog indexes, and 12 mapping lookup indexes.
- **ORM Models & Exports:** Added `MitreTactic`, `MitreTechnique`, and `MitreMapping` to `backend/app/db/models.py` and exported them in `backend/app/db/__init__.py`.
- **Backend Module (`backend/app/modules/mitre/`):**
  - `catalog_seed.py`: Exact 15 Enterprise ATT&CK `v20.1` tactics (`TA0043`–`TA0040`, including `TA0005` Stealth and `TA0112` Defense Impairment) and 22 `curated_starter` techniques/sub-techniques (incl. 5 v20 AI entries: `T1699`, `T1698`, `T1700`, `T1685.007`, `T1608.007`) + honest `STARTER_SCOPE_NOTE`.
  - `stix_importer.py`: Bounded offline STIX 2.1 `bundle` importer (`25 MiB` cap, `422` on non-bundle payloads).
  - `service.py`: Idempotent starter seeding, cross-module `mitre_techniques` array aggregation (M24/M25/M26/M16), SSRF-checked mapping creation (`resolve_dns=False`), strict no-leak org scoping, and redacted `mitre.mapping_added` audit logging.
  - `router.py` (mounted at `/api/v1/mitre` in `backend/app/api/v1/router.py`): `POST /catalog/seed`, `POST /catalog/import`, `GET /matrix`, `GET /techniques/{technique_id}`, `POST /mappings`, `DELETE /mappings/{mapping_id}`.
- **Dashboard Hook:** Added `mapped_mitre_techniques` KPI in `backend/app/modules/dashboard/router.py` and `frontend/src/features/dashboard/DashboardView.tsx`.
- **Frontend UI & Build:**
  - Added `frontend/src/features/mitre/MitreExplorerView.tsx` (starter banner, admin-only seed/STIX import, filters, 15-column matrix heatmap, technique inspector with non-clickable defanged IOCs, viewer read-only mode).
  - Added lazy route `#/mitre` under `Analysis` group in `frontend/src/app/App.tsx` (automatically indexed in `CommandPalette`) and updated footer to `P6.2 M29 Threat Correlation Engine next`.
  - Added `p6-mitre` manual chunk in `frontend/vite.config.ts` (`13.27 kB` / `3.88 kB` gzip).
- **Tests:** Added `backend/tests/test_mitre.py` (`4` tests) and `frontend/tests/MitreExplorerView.test.tsx` (`2` tests); updated `test_database.py`, `test_system_schema.py`, `test_dashboard_and_settings.py`, and `DashboardView.test.tsx` for head `20261219_0028` (`28` revisions, `49` tables, `mapped_mitre_techniques`).
- **Verification:** `ruff check`/`format` PASS (`221` files), `pytest` `219 passed, 1 deselected, 1 warning`, `tsc`/`eslint` PASS, `vitest` `32/32` files (`98/98` tests), `vite build` PASS (zero `>500 kB` warnings), live Neon PG 18.7 `m02-test` round-trip (`0027 -> 0028 -> 0027 -> 0028`) PASS (`TABLE_COUNT=49`, `RLS=(True, True)`, `DBL_CK=0`).
