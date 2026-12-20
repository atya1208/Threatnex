# M40 & M41 — STIX 2.1 & TAXII 2.1: Testing Report

| Field | Value |
| :--- | :--- |
| **Modules** | M40 (STIX 2.1 Import/Export) & M41 (TAXII 2.1 Integration) (`P6.4`) |
| **Branch** | `feat/m40-m41-stix-taxii` (stacked on `feat/m38-m39-ai-assistant-local-ai` @ `c1576bb`) |
| **Migration** | `20261219_0031_stix_taxii.py` (`TABLE_COUNT: 53 -> 55`) |
| **Overall Verdict** | **PASS (Unit, Frontend, Offline DDL & Live Neon `0031` Round-Trip Verified)** |

## QA Results
- **Backend:**
  - `uv run --locked ruff check app alembic tests`: `All checks passed!` (`EXIT=0`)
  - `uv run --locked ruff format --check app alembic tests`: `244 files already formatted` (`EXIT=0`)
  - `uv run --locked pytest -q -m "not postgres_integration"`: **`232 passed, 1 deselected, 1 warning in 31.33s`** (`EXIT=0`)
- **Frontend:**
  - `npm run typecheck`: `0` errors (`EXIT=0`)
  - `npm run lint`: `0` errors (`EXIT=0`)
  - `npm run test`: **`35/35` files, `104/104` tests passed** (`EXIT=0`)
  - `npm run build`: Built in `2.32s`, zero `>500 kB` warnings (`p6-stix-rdo7kUrg.js` **`11.20 kB`** / `3.26 kB` gzip)
- **Offline DDL:** `UPGRADE RC=0 CK_COUNT=13 DOUBLE_PREFIX=NONE (PASS)`, `DOWNGRADE RC=0 CK_COUNT=0 DOUBLE_PREFIX=NONE (PASS)`
- **Live Neon PG 18.7 (`m02-test`):**
  - Round-trip: `0030` → `upgrade head` (`RC=0`) → `downgrade 20261219_0030` (`RC=0`) → `upgrade head` (`RC=0`)
  - `FINAL_REV=[('20261219_0031',)] TABLE_COUNT=55`
  - `taxii_connections`: `RLS=(True, True)`, `POL_COUNT=1` (`taxii_connections_tenant_isolation`, `ALL`), `CK=7`, `DBL_CK=0`, `UQ=['uq_taxii_conn_org_name']`, `IX=['ix_taxii_conn_org_enabled']`
  - `stix_exchange_runs`: `RLS=(True, True)`, `POL_COUNT=1` (`stix_exchange_runs_tenant_isolation`, `ALL`), `CK=6`, `DBL_CK=0`, `UQ=[]`, `IX=['ix_stix_runs_org_created']`
