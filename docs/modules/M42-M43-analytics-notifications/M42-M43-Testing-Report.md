# M42 & M43 — Advanced Analytics & Notification Engine: Testing Report

| Field | Value |
| :--- | :--- |
| **Modules** | M42 (Advanced Analytics) & M43 (Notification Engine) (`P6.5`) |
| **Branch** | `feat/m42-m43-analytics-notifications` (stacked on `feat/m40-m41-stix-taxii` @ `e5ebc81`) |
| **Migration** | `20261219_0032_analytics_notifications.py` (`TABLE_COUNT: 55 -> 57`) |
| **Overall Verdict** | **PASS (Unit, Frontend, Offline DDL & Live Neon `0032` Round-Trip Verified)** |

## QA Results
- **Backend:**
  - `uv run --locked ruff check app alembic tests`: `All checks passed!` (`EXIT=0`)
  - `uv run --locked ruff format --check app alembic tests`: `252 files already formatted` (`EXIT=0`)
  - `uv run --locked pytest -q -m "not postgres_integration"`: **`234 passed, 1 deselected, 1 warning in 32.54s`** (`EXIT=0`)
- **Frontend:**
  - `npm run typecheck`: `0` errors (`EXIT=0`)
  - `npm run lint`: `0` errors (`EXIT=0`)
  - `npm run test`: **`36/36` files, `106/106` tests passed** (`EXIT=0`)
  - `npm run build`: Built in `3.34s`, zero `>500 kB` warnings (`p6-analytics-DIO4Z3vn.js` **`4.55 kB`** / `1.82 kB` gzip; `p6-notifications-BlANPBCE.js` **`7.23 kB`** / `2.23 kB` gzip)
- **Offline DDL:** `UPGRADE RC=0 CK_COUNT=9 DOUBLE_PREFIX=NONE (PASS)`, `DOWNGRADE RC=0 CK_COUNT=0 DOUBLE_PREFIX=NONE (PASS)`
- **Live Neon PG 18.7 (`m02-test`):**
  - Round-trip: `0031` → `upgrade head` (`RC=0`) → `downgrade 20261219_0031` (`RC=0`) → `upgrade head` (`RC=0`)
  - `FINAL_REV=[('20261219_0032',)] TABLE_COUNT=57`
  - `notification_rules`: `RLS=(True, True)`, `POL_COUNT=1` (`notification_rules_tenant_isolation`, `ALL`), `CK=5`, `DBL_CK=0`, `UQ=['uq_notif_rules_org_name']`, `IX=['ix_notif_rules_org_enabled_event']`
  - `notifications`: `RLS=(True, True)`, `POL_COUNT=1` (`notifications_tenant_isolation`, `ALL`), `CK=4`, `DBL_CK=0`, `UQ=[]`, `IX=['ix_notif_org_created', 'ix_notif_org_status_created']`
