# M28 — MITRE ATT&CK Explorer: Testing Report

| Field | Value |
| :--- | :--- |
| **Module** | M28 — MITRE ATT&CK Explorer (`P6.1`) |
| **Branch** | `feat/m28-mitre-attack-explorer` (stacked on `feat/p5-provider-adapter-framework` @ `c550463`) |
| **Migration** | `20261219_0028_mitre_attack_explorer.py` (`TABLE_COUNT: 46 -> 49`) |
| **Date (UTC)** | `2026-12-19` |
| **Overall Verdict** | **PASS (Unit, Frontend, Offline DDL & Live Neon `0028` Round-Trip Verified)** |

## 1. Automated Backend & Frontend QA Results

| Gate | Result | Exit Code |
| :--- | :--- | :--- |
| `uv run --locked ruff check app alembic tests` | `All checks passed!` | `0` |
| `uv run --locked ruff format --check app alembic tests` | `221 files already formatted` | `0` |
| `uv run --locked pytest -q -m "not postgres_integration"` | **`219 passed, 1 deselected, 1 warning`** (`18.25s`) | `0` |
| `npx tsc --noEmit` | 0 errors | `0` |
| `npx eslint src tests` | 0 errors | `0` |
| `npx vitest run` | **`32/32` files, `98/98` tests passed** (`23.62s`) | `0` |
| `npx vite build` | Built in `2.63s`, **zero `>500 kB` warnings** | `0` |

### Key M28 Vite Build Chunks
- `p6-mitre-CVrT0tvC.js` — `13.27 kB` (`3.88 kB` gzip)
- `DashboardView-C2yOshqG.js` — `13.29 kB`
- `p4-recommender-Cc9XHHNp.js` — `14.83 kB`
- `p2-reports-DRqzgDUf.js` — `21.47 kB`
- `p3-hunting-D_TYGWIJ.js` — `24.65 kB`
- `index-QXiIAZI_.js` — `44.28 kB`
- `phase3-iocs-ZYKzrBMf.js` — `69.38 kB`
- `phase3-intel-Bb5YHCu_.js` — `83.97 kB`
- `phase2-feeds-D3jzXdrf.js` — `96.03 kB`
- `react-vendor-CI6SGl1L.js` — `223.08 kB`

## 2. Key M28 Test Coverage

### Backend (`backend/tests/test_mitre.py` — 4 tests)
- `test_v20_1_seed_contains_15_tactics_and_ai_techniques` (`SEED_TACTICS=15`, `SEED_TECHNIQUES=22`, incl. `TA0005` Stealth, `TA0112` Defense Impairment, and 5 v20 AI entries: `T1699`, `T1698`, `T1700`, `T1685.007`, `T1608.007`).
- `test_offline_stix_importer_handles_tactic_parent_sub_and_rejects_bad_payload` (STIX 2.1 `bundle` upsert + `422` reject on invalid payload).
- `test_matrix_aggregates_explicit_mappings_and_entity_arrays` (combines `mitre_mappings` + M24/M25/M26/M16 `mitre_techniques` arrays).
- `test_no_leak_scoping_ssrf_and_rbac_on_mappings` (enforces org-private override on org-scoped/IOC/hunt-case targets, SSRF rejection, viewer `403`).

### Regression Updates
- Updated `test_database.py`, `test_system_schema.py`, `test_dashboard_and_settings.py`, and `DashboardView.test.tsx` for head `20261219_0028` (`28` revisions, `49` tables, `mapped_mitre_techniques` KPI).

### Frontend (`frontend/tests/MitreExplorerView.test.tsx` — 2 tests)
- `renders all 15 v20.1 tactics, honest starter banner, technique inspector, and non-clickable defanged IOC`
- `hides catalog admin and mapping mutation controls for viewer role`

## 3. Offline SQL & Live Neon `m02-test` Migration Verification

### Offline DDL
- Upgrade (`0027 -> 0028`): `RC=0`, `CK_COUNT=18`, `DOUBLE_PREFIX=NONE (PASS)`.
- Downgrade (`0028 -> 0027`): `RC=0`, `CK_COUNT=0`, `DOUBLE_PREFIX=NONE (PASS)`, `DOWN_DROP_COUNT=34`.

### Live Neon PostgreSQL 18.7 (`m02-test` Disposable Branch)
- Preflight: `.gitignore:3:.env.*`, mode `600`, `SCHEME=postgresql+psycopg`, `POOLED=False`, `DB=neondb`.
- Identity: `DB=neondb`, `USER=neondb_owner`, `PG=PostgreSQL 18.7`.
- Round-trip: `PRE_REV=[('20261219_0027',)]` -> `UPGRADE_1_RC=0` -> `DOWNGRADE_0027_RC=0` -> `UPGRADE_2_RC=0`.
- Final schema: `FINAL_REV=[('20261219_0028',)]`, **`TABLE_COUNT=49`**.

| Table | RLS `(enabled, forced)` | Policies | `ck_*` | Double-Prefixed | Unique Indexes | Lookup Indexes |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `mitre_tactics` | `(True, True)` | `4` (`delete/insert/read/update`) | `5` | `0` | `uq_mitre_tactics_org`, `uq_mitre_tactics_shared` | `ix_mitre_tactics_domain_order` |
| `mitre_techniques` | `(True, True)` | `4` (`delete/insert/read/update`) | `5` | `0` | `uq_mitre_tech_org`, `uq_mitre_tech_shared` | `ix_mitre_tech_dom_sub_id`, `ix_mitre_tech_parent_id` |
| `mitre_mappings` | `(True, True)` | `4` (`delete/insert/read/update`) | `8` | `0` | `[]` | `12` (`8` FK cols + `entity_type`, `org_created_at`, `tactic_id`, `technique_id`) |

## 4. Inherited Open Items (Unchanged)
1. **`NOBYPASSRLS` runtime DB role & 2-org RLS query probe:** `BLOCKED` (Neon `neondb_owner` has `rolbypassrls=True`).
2. **Live `pg_dump` / `pg_restore` backup & restore check:** `NOT RUN` (local PG client binaries absent).
3. **Dev-only npm audit advisories (`DEP-001`–`DEP-003`):** `OPEN` (`@vitest/mocker`, `vitest`, `tinypool`); `npm audit fix --force` not run.
4. **`StarletteDeprecationWarning`:** `1` non-blocking warning in pytest output.
5. **P1 visual screenshots:** `NOT RUN`.
