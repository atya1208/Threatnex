# M40 & M41 — STIX 2.1 & TAXII 2.1: Change Log

## `2026-12-20` — Initial M40–M41 Implementation (`feat/m40-m41-stix-taxii`)
- Added `backend/alembic/versions/20261219_0031_stix_taxii.py` (`TABLE_COUNT: 53 -> 55`) creating `taxii_connections` and `stix_exchange_runs` with strict org-private `FORCE RLS`.
- Added `TaxiiConnection` and `StixExchangeRun` in `backend/app/db/models.py` and exported in `backend/app/db/__init__.py`.
- Added `backend/app/modules/stix_taxii/` (`schemas.py`, `stix_codec.py`, `taxii_client.py`, `service.py`, `router.py`), mounted at `/api/v1/stix-taxii`.
- Added `stix_exchange_runs_total` KPI in `backend/app/modules/dashboard/router.py` and `frontend/src/features/dashboard/DashboardView.tsx`.
- Added `frontend/src/features/stix-taxii/StixTaxiiView.tsx`, `#/stix-taxii` route in `App.tsx`, and `p6-stix` chunk in `vite.config.ts`.
- Added `backend/tests/test_stix_taxii.py` and `frontend/tests/StixTaxiiView.test.tsx`; updated regression suites for head `20261219_0031` (`31` revisions, `55` tables).
