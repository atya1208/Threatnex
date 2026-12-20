# P3 — Threat Hunting Room Testing Report

- **Date (UTC):** `2026-12-19`
- **Branch:** `feat/p3-threat-hunting-room` (stacked on `feat/p2-report-studio-export` @ `d1b8445`)
- **Migration Tested:** `20261219_0025_threat_hunting_room.py`

## Backend Quality Gates
| Gate | Command | Result | Exit Code |
| :--- | :--- | :--- | :--- |
| Ruff check | `uv run --locked ruff check app alembic tests` | `All checks passed!` | `0` |
| Ruff format | `uv run --locked ruff format --check app alembic tests` | `201 files already formatted` | `0` |
| Pytest unit suite | `uv run --locked pytest -q -m "not postgres_integration"` | **`203 passed, 1 deselected, 1 warning`** (`15.98s`) | `0` |

### New Backend Tests (`backend/tests/test_hunting.py` — 6 tests)
1. `test_create_update_and_clone_case_lifecycle` (case code generation, tag normalization, close/reopen `closed_at`, preservation hold, clone UUID remapping)
2. `test_local_pivot_enrichment_risk_and_unavailable_semantics` (missing M22/M23 -> `pivot_unavailable` never assumed benign; M22 IP+ASN & M23 risk attach; Campaign -> CVE -> CERT-In chain)
3. `test_manual_pivot_self_loop_ssrf_and_replay_determinism` (defanged hypothesis node, self-loop `422`, SSRF `127.0.0.1` `422`, deterministic step ordering/counts)
4. `test_hunt_case_to_m36_report_autopopulate_bridge` (`assemble_from_context` w/ `threat_hunting_detection`, defanged indicators, `HYPOTHESIS` markers, `E-01` citation)
5. `test_retention_policies_default_48h_and_dry_run_skips_preserved` (`transient_noise` `48h` default, `deleted_count=0`, skips preserved/report-linked bookmarks, cases, evidence)
6. `test_rbac_csrf_and_retention_admin_only` (viewer `403`, analyst `403` on retention, missing CSRF `403`, admin retention PATCH `200`)

Updated tests: `test_database.py`, `test_system_schema.py`, `test_dashboard_and_settings.py` (head `20261219_0025`, `25` revisions, `6` new tables, `total_hunt_cases` & `active_hunt_cases`).

## Frontend Quality Gates
| Gate | Command | Result | Exit Code |
| :--- | :--- | :--- | :--- |
| TypeScript | `npm run typecheck` (`tsc --noEmit`) | 0 errors | `0` |
| ESLint | `npm run lint` (`eslint src tests`) | 0 errors | `0` |
| Vitest | `npm run test` (`vitest run`) | **`30/30` files, `92/92` tests passed** (`20.76s`) | `0` |
| Vite Build | `npm run build` (`tsc --noEmit && vite build`) | Built in `2.37s`, **zero `>500 kB` chunk warnings** | `0` |

### Notable Vite Bundle Sizes
- `dist/assets/p3-hunting-*.js`: **`24.65 kB`** (`6.84 kB` gzip)
- `dist/assets/p2-reports-*.js`: **`21.47 kB`** (`5.64 kB` gzip)
- `dist/assets/index-*.js`: **`43.61 kB`** (`12.59 kB` gzip)
- `dist/assets/react-vendor-*.js`: **`223.08 kB`** (`69.10 kB` gzip)

### New Frontend Tests (`frontend/tests/HuntingRoomView.test.tsx` — 2 tests)
- 4-panel render, non-clickable defanged IOC, dashed hypothesis SVG edge (`data-edge-hypothesis="true"`, `stroke-dasharray="6 4"`), deterministic Replay tab scrubber, manual offline pivot submit.
- Viewer read-only mode hides Create, Manual Pivot, Clone Hunt, and Retention Dry-Run controls.

## Live Neon `m02-test` Verification (`PostgreSQL 18.7`, `neondb / neondb_owner`, direct non-pooled host)
- `backend/.env.neon-test`: git-ignored (`.gitignore:3:.env.*`), mode `600`, `postgresql+psycopg://`, non-pooled host.
- Round-trip: `upgrade head` (`RC=0`) → `downgrade 20261219_0024` (`RC=0`) → `upgrade head` (`RC=0`).
- Final state: **`FINAL_REV=20261219_0025 TABLE_COUNT=43`**.
- `hunt_cases`: `RLS=(True, True)`, `hunt_cases_tenant_isolation (ALL)`, `CK_COUNT=5`, `DBL_CK=0`, `IX_COUNT=2`
- `hunt_nodes`: `RLS=(True, True)`, `hunt_nodes_tenant_isolation (ALL)`, `CK_COUNT=6`, `DBL_CK=0`, `IX_COUNT=2`
- `hunt_edges`: `RLS=(True, True)`, `hunt_edges_tenant_isolation (ALL)`, `CK_COUNT=5`, `DBL_CK=0`, `IX_COUNT=3`
- `hunt_evidence`: `RLS=(True, True)`, `hunt_evidence_tenant_isolation (ALL)`, `CK_COUNT=6`, `DBL_CK=0`, `IX_COUNT=1`
- `hunt_timeline_events`: `RLS=(True, True)`, `hunt_timeline_events_tenant_isolation (ALL)`, `CK_COUNT=4`, `DBL_CK=0`, `IX_COUNT=1`
- `retention_policies`: `RLS=(True, True)`, `retention_policies_tenant_isolation (ALL)`, `CK_COUNT=2`, `DBL_CK=0`, `IX_COUNT=0`
- `intelligence_bookmarks`: `BOOKMARKS_NEW_COLS=['expires_at', 'is_preserved', 'preserved_at', 'preserved_by_user_id', 'retention_hold_reason']`, `RLS=(True, True)`.

## Inherited Open Items (Unchanged)
- `NOBYPASSRLS` runtime DB role & 2-org RLS query probe: **`BLOCKED`** (Neon `neondb_owner` has `rolbypassrls=True`).
- Live `pg_dump` / `pg_restore`: **`NOT RUN`** (local PG client binaries absent).
- Dev-only npm audit advisories `DEP-001`–`DEP-003`: **`OPEN`** (no `--force` run).
- `StarletteDeprecationWarning` (`httpx` / `starlette.testclient`): **`OPEN`** (non-blocking).
- P1 manual browser screenshots: **`NOT RUN`**.
