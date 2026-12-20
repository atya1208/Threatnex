# M46 — Testing & Verification Report (`Detection Engineering Workbench`)

| Field | Value |
| :--- | :--- |
| **Module** | M46 — Detection Engineering Workbench (YARA / Sigma / Snort / Suricata / KQL Rule Library) |
| **Branch** | `feat/m46-detection-rules-workbench` (from `feat/ops-01-rls-backup-audit` @ `6f50087`) |
| **Migration** | `20261219_0033_detection_rules.py` (`33` revisions, **`58` tables**) |
| **Budget / New Deps** | ₹0 — zero new Python or npm dependencies |
| **Status** | **COMPLETE (Offline SQL, Live Neon PG 18.7 Round-Trip & `dev_smoke.sh` PASS)** |

## 1. Alembic Offline SQL Check

- `UPGRADE`: `RC=0`, `CK_COUNT=10`, `DOUBLE_PREFIX=NONE` (**PASS**)
- `DOWNGRADE`: `RC=0`, `CK_COUNT=0`, `DOUBLE_PREFIX=NONE` (**PASS**)

## 2. Live Neon PostgreSQL 18.7 (`m02-test`) Round-Trip

- Executed strictly against direct non-pooled `m02-test` endpoint (`backend/.env.neon-test`, mode `600`, git-ignored; credentials never printed).
- Cycle: `20261219_0032` → `upgrade head` (`RC=0`) → `downgrade 20261219_0032` (`RC=0`) → `upgrade head` (`RC=0`).
- Post-migration catalog verification:
  - `FINAL_REV`: `[('20261219_0033',)]`
  - `TABLE_COUNT`: **`58`**
  - `detection_rules`: `RLS=(True, True)` (`ENABLE` + `FORCE ROW LEVEL SECURITY`)
  - `POL_COUNT`: `1` — `[('detection_rules_tenant_isolation', 'ALL')]`
  - `CK`: `10`, `DBL_CK`: `0`
  - `UQ`: `['uq_detection_rules_org_code']`
  - `IX`: `['ix_detection_rules_org_fmt_status', 'ix_detection_rules_org_linked']`

## 3. Full Local QA Suite (`./scripts/dev_smoke.sh` — `EXIT=0`)

| Gate | Result |
| :--- | :--- |
| Backend `ruff check` | **PASS** (`All checks passed!`) |
| Backend `ruff format --check` | **PASS** (`260 files already formatted`) |
| Backend `pytest -q -m "not postgres_integration"` | **PASS** (`242 passed, 1 deselected, 1 warning in 25.57s`) |
| Frontend `tsc --noEmit` | **PASS** (`0` errors) |
| Frontend `eslint src tests` | **PASS** (`0` errors) |
| Frontend `vitest run` | **PASS** (`38/38` files, `111/111` tests in `26.72s`) |
| Frontend `vite build` | **PASS** (`2.12s`, zero `>500 kB` warnings; `p6-detections-nCGE42D1.js` **`9.74 kB`** / `3.06 kB` gzip) |
| Production `npm audit --omit=dev` | **PASS** (`found 0 vulnerabilities`) |

## 4. Security & Safety Checks

- Strictly org-private `FORCE ROW LEVEL SECURITY` on `detection_rules`.
- Rule content stored and rendered strictly as plain text (zero `eval`/`exec`, zero `innerHTML`/`dangerouslySetInnerHTML`, zero dynamic HTML injection).
- CSRF enforcement (`enforce_csrf=True`) on all mutating routes; `extra="forbid"` request validation; role checks (`viewer` read-only / `403` on writes).
- Static offline format sanity validator only (`validator.py`) — zero live external calls.
- Zero auth tokens or rule drafts in `localStorage`.

## 5. Inherited Operational Notes

- `BLK-01`: Provision dedicated `NOBYPASSRLS` runtime DB role before multi-tenant production traffic (Neon `neondb_owner` has `rolbypassrls=True`).
- `BLK-02`: Local `psql`/`pg_dump`/`pg_restore` binaries not installed (`scripts/verify_rls_and_backup.sh` exits cleanly with code `10`).
- `DEP-001`–`DEP-003`: Dev-only npm audit advisories remain open without `--force`; production runtime dependencies have `0` vulnerabilities.
