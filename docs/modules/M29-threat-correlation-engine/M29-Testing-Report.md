# M29 — Threat Correlation Engine: Testing Report

| Field | Value |
| :--- | :--- |
| **Module** | M29 — Threat Correlation Engine (`P6.2`, final Phase 3 module) |
| **Branch** | `feat/m29-threat-correlation-engine` (stacked on `feat/m28-mitre-attack-explorer` @ `d88e011`) |
| **Migration** | `20261219_0029_threat_correlation_engine.py` (`TABLE_COUNT: 49 -> 51`) |
| **Date (UTC)** | `2026-12-19` |
| **Overall Verdict** | **PASS (Unit, Frontend, Offline DDL & Live Neon `0029` Round-Trip Verified)** |

## 1. Step 0 Verification Check (M28)
- **`CommandPalette.tsx` & `#/mitre`:** Confirmed `App.tsx` dynamically derives Ctrl+K palette commands from `NAV_ITEMS`, which already includes `mitre` (`Analysis` group). Adding `threat-correlation` to `NAV_ITEMS` wires both `#/mitre` and `#/threat-correlation` automatically.
- **`mitre_mappings` duplicate guard (`service.py` / `0028`):** Not currently guarded (no unique index on `(technique_id, entity_type, target_fk)` and no pre-insert dedup check in `create_mitre_mapping()`). Reported honestly without altering migration `0028`.

## 2. Automated Backend & Frontend QA Results

| Gate | Result | Exit Code |
| :--- | :--- | :--- |
| `uv run --locked ruff check app alembic tests` | `All checks passed!` | `0` |
| `uv run --locked ruff format --check app alembic tests` | `228 files already formatted` | `0` |
| `uv run --locked pytest -q -m "not postgres_integration"` | **`223 passed, 1 deselected, 1 warning`** (`25.67s`) | `0` |
| `npm run typecheck` (`tsc --noEmit`) | 0 errors | `0` |
| `npm run lint` (`eslint src tests`) | 0 errors | `0` |
| `npm run test` (`vitest run`) | **`33/33` files, `100/100` tests passed** (`28.19s`) | `0` |
| `npm run build` (`tsc --noEmit && vite build`) | Built in `2.88s`, **zero `>500 kB` warnings** | `0` |

### All Vite Production Build Chunks
- `index.html` — `0.86 kB` (`0.45 kB` gzip)
- `index-C7i1Gz9y.css` — `23.54 kB` (`4.92 kB` gzip)
- `AuditLogView-D_DRHy-m.js` — `6.92 kB` (`2.41 kB` gzip)
- `UsersManagementView-BBNE-oY1.js` — `8.71 kB` (`2.97 kB` gzip)
- `SchemaInspectorPanel-CVVEMdaE.js` — `8.86 kB` (`2.50 kB` gzip)
- `SettingsView-BwF_sg-4.js` — `9.42 kB` (`2.82 kB` gzip)
- `WorkspaceView-DCHreAmQ.js` — `12.69 kB` (`3.06 kB` gzip)
- `p6-mitre-CVrT0tvC.js` — `13.27 kB` (`3.88 kB` gzip)
- `DashboardView-DsiPAkPs.js` — `13.59 kB` (`2.84 kB` gzip)
- `p4-recommender-Cc9XHHNp.js` — `14.83 kB` (`4.07 kB` gzip)
- `p6-correlation-B-gfJO0z.js` — **`19.02 kB`** (`5.42 kB` gzip)
- `p2-reports-DRqzgDUf.js` — `21.47 kB` (`5.65 kB` gzip)
- `p3-hunting-D_TYGWIJ.js` — `24.65 kB` (`6.84 kB` gzip)
- `index-CnpVs_iy.js` — `44.71 kB` (`12.84 kB` gzip)
- `phase3-iocs-ZYKzrBMf.js` — `69.38 kB` (`13.52 kB` gzip)
- `phase3-intel-Bb5YHCu_.js` — `83.97 kB` (`11.98 kB` gzip)
- `phase2-feeds-D3jzXdrf.js` — `96.03 kB` (`17.15 kB` gzip)
- `react-vendor-CI6SGl1L.js` — `223.08 kB` (`69.10 kB` gzip)

## 3. Key M29 Test Coverage

### Backend (`backend/tests/test_threat_correlation.py` — 4 tests)
- `test_engine_direct_derived_canonical_ordering_and_cross_org_isolation` (direct M24–M28 links, derived `shared_ioc`/`shared_cve`/`shared_mitre_overlap >= 2` defaulting to `hypothesis` with limitation text, canonical `left < right`, zero self-links, `org_A ↔ org_B` blocked, IOC pairs forced org-private).
- `test_neighborhood_bfs_depth_and_truncation_flag` (`depth=1/2`, `truncated=True/False`, solid vs hypothesis edge flags).
- `test_rerun_preserves_analyst_review_and_manual_ssrf_and_no_leak` (idempotent re-run preserves `confirmed`/`analyst_assessment`, M09 static SSRF `422`, manual IOC forces org-private even if `is_shared=True`, redacted `threat_correlation.*` audit events).
- `test_escalate_to_hunt_and_rbac_csrf_guards` (`viewer` `403`, `analyst` blocked on `scope="all"` `403`, missing CSRF `403`, `escalate-to-hunt` creates `HuntCase` + 2 `HuntNode`s incl. `custom_artifact` + `HuntEdge` w/ `is_hypothesis=True`, review upgrade to `analyst_assessment`).

### Frontend (`frontend/tests/ThreatCorrelationView.test.tsx` — 2 tests)
- `renders hypothesis banner, non-clickable defanged IOC, SVG edges, and escalate action`
- `hides mutation controls for viewer role`

### Regression Updates
- Updated `test_database.py`, `test_system_schema.py`, `test_dashboard_and_settings.py`, and `DashboardView.test.tsx` for head `20261219_0029` (`29` revisions, `51` tables incl. `alembic_version`, `total_entity_correlations`, `confirmed_entity_correlations`).

## 4. Offline SQL & Live Neon `m02-test` Migration Verification

### Offline DDL
- Upgrade (`0028 -> 0029`): `RC=0`, `CK_COUNT=21`, `DBL_COUNT=0`, `DBL=[]`, `OFFLINE_DDL=PASS`.
- Downgrade (`0029 -> 0028`): `RC=0`, `CK_COUNT=0`, `DBL_COUNT=0`, `DROPS=19`.

### Live Neon PostgreSQL 18.7 (`m02-test`)
- Preflight: `.gitignore:3:.env.*`, mode `600`, `SCHEME=postgresql+psycopg`, `POOLED=False`, `DB=neondb`.
- Identity: `DB=neondb`, `USER=neondb_owner`, `PG=PostgreSQL 18.7`.
- Round-trip: `PRE_REV=[('20261219_0028',)]` → `UPGRADE_1_RC=0` → `DOWNGRADE_0028_RC=0` → `UPGRADE_2_RC=0`.
- Final schema: `FINAL_REV=[('20261219_0029',)]`, **`TABLE_COUNT=51`**.

| Table | RLS `(enabled, forced)` | Policies | `ck_*` | Double-Prefixed | Unique Indexes | Lookup Indexes |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `entity_correlations` | `(True, True)` | `4` (`delete/insert/read/update`) | `13` | `0` | `uq_entity_corr_org_pair`, `uq_entity_corr_shared_pair` | `ix_entity_corr_left_key`, `ix_entity_corr_org_score`, `ix_entity_corr_relation_type`, `ix_entity_corr_review_status`, `ix_entity_corr_right_key` |
| `entity_correlation_runs` | `(True, True)` | `4` (`delete/insert/read/update`) | `8` | `0` | `[]` | `ix_entity_corr_runs_org_started`, `ix_entity_corr_runs_status` |

## 5. Inherited Open Items (Unchanged)
1. **`NOBYPASSRLS` runtime DB role & 2-org RLS query probe:** `BLOCKED` (Neon `neondb_owner` has `rolbypassrls=True`).
2. **Live `pg_dump` / `pg_restore` backup & restore check:** `NOT RUN`.
3. **Dev-only npm audit advisories (`DEP-001`–`DEP-003`):** `OPEN` (`npm audit fix --force` not run).
4. **`StarletteDeprecationWarning`:** `1` non-blocking warning in pytest.
5. **P1 visual screenshots:** `NOT RUN`.
6. **M28 note:** `mitre_mappings` has no unique index / dedup check on `(technique_id, entity_type, target_fk)`.
