# P4 — Intelligence Topic Recommender Testing Report

- **Date (UTC):** `2026-12-19`
- **Branch:** `feat/p4-topic-recommender` (stacked on `feat/p3-threat-hunting-room` @ `9de5350`)
- **Migration:** `20261219_0026_topic_recommendations.py`

## Step 0 — Live Neon Read-Only P3 Unique Index Check
All 5 P3 unique indexes confirmed present (`MISSING_P3_UQ: []`):
- `hunt_cases.uq_hunt_cases_org_code`
- `hunt_edges.uq_hunt_edges_case_rel`
- `hunt_nodes.uq_hunt_nodes_case_key`
- `hunt_timeline_events.uq_hunt_timeline_case_step`
- `retention_policies.uq_retention_policies_org_class`

## Backend Quality Gates
| Gate | Command | Result | Exit Code |
| :--- | :--- | :--- | :--- |
| Ruff check | `uv run --locked ruff check app alembic tests` | `All checks passed!` | `0` |
| Ruff format | `uv run --locked ruff format --check app alembic tests` | `208 files already formatted` | `0` |
| Pytest unit suite | `uv run --locked pytest -q -m "not postgres_integration"` | **`210 passed, 1 deselected, 1 warning`** (`17.35s`) | `0` |
| Offline upgrade SQL | `alembic upgrade 20261219_0025:20261219_0026 --sql` | `CK_COUNT=13 DOUBLE_PREFIX=NONE (PASS)` | `0` |
| Offline downgrade SQL | `alembic downgrade 20261219_0026:20261219_0025 --sql` | `CK_COUNT=0 DOUBLE_PREFIX=NONE (PASS) DOWN_DROP_COUNT=11` | `0` |

### New Backend Tests (`backend/tests/test_recommendations.py` — 7 tests)
1. `test_all_12_categories_map_to_valid_p2_templates`
2. `test_empty_db_fabricates_zero_recommendations`
3. `test_scoring_integrity_reliability_freshness_interests_and_cap`
4. `test_generate_candidates_grounded_across_real_entities`
5. `test_idempotent_regeneration_preserves_decisions`
6. `test_convert_to_hunt_report_and_bookmark`
7. `test_router_rbac_csrf_and_filters`

Updated tests: `test_database.py`, `test_system_schema.py`, `test_dashboard_and_settings.py` (incl. `preferred_sectors`/`preferred_regions` defaults, normalization, audit, and `>20` item `422`).

## Frontend Quality Gates
| Gate | Command | Result | Exit Code |
| :--- | :--- | :--- | :--- |
| TypeScript | `npm run typecheck` (`tsc --noEmit`) | 0 errors | `0` |
| ESLint | `npm run lint` (`eslint src tests`) | 0 errors | `0` |
| Vitest | `npm run test` (`vitest run`) | **`31/31` files, `94/94` tests passed** (`22.37s`) | `0` |
| Vite Build | `npm run build` (`tsc --noEmit && vite build`) | Built in `1.94s`, **zero `>500 kB` chunk warnings** | `0` |

### Vite Chunk Sizes
- `dist/assets/p4-recommender-lHnBNw0t.js`: **`14.83 kB`** (`4.07 kB` gzip)
- `dist/assets/p2-reports-BwlA0x0-.js`: **`21.47 kB`** (`5.64 kB` gzip)
- `dist/assets/p3-hunting-DvjdJKtP.js`: **`24.65 kB`** (`6.84 kB` gzip)
- `dist/assets/index-C_ty5u70.js`: **`44.00 kB`** (`12.69 kB` gzip)
- `dist/assets/react-vendor-CI6SGl1L.js`: **`223.08 kB`** (`69.10 kB` gzip)

## Live Neon `m02-test` Verification (`PostgreSQL 18.7`, `neondb / neondb_owner`, direct non-pooled host)
- `backend/.env.neon-test`: git-ignored (`.gitignore:3:.env.*`), mode `600`, `postgresql+psycopg://`, non-pooled host.
- Round-trip: `upgrade head` (`RC=0`) → `downgrade 20261219_0025` (`RC=0`) → `upgrade head` (`RC=0`).
- Final state: **`FINAL_REV=20261219_0026 TABLE_COUNT=45`**.
- `topic_recommendations`: `RLS=(True, True)`, `topic_recommendations_tenant_isolation (ALL)`, `CK=12`, `DBL_CK=0`, `UQ=['uq_topic_recs_org_dedup']`, `IX=['ix_topic_recs_org_cat_score', 'ix_topic_recs_org_generated_at']`.
- `topic_recommendation_decisions`: `RLS=(True, True)`, `topic_rec_decisions_tenant_isolation (ALL)`, `CK=1`, `DBL_CK=0`, `UQ=['uq_topic_rec_decisions_org_rec']`, `IX=['ix_topic_rec_decisions_org_dec_at']`.
- `user_settings`: `['preferred_regions', 'preferred_sectors']`, `RLS=(True, True)`.

## Inherited Open Items
- `NOBYPASSRLS` runtime DB role & 2-org RLS query probe: **`BLOCKED`** (`neondb_owner` has `rolbypassrls=True`).
- Live `pg_dump` / `pg_restore`: **`NOT RUN`** (local PG client binaries absent).
- Dev-only npm audit advisories `DEP-001`–`DEP-003`: **`OPEN`** (no `--force` run).
- `StarletteDeprecationWarning` (`httpx` / `starlette.testclient`): **`OPEN`** (non-blocking).
- P1 manual browser screenshots: **`NOT RUN`**.
