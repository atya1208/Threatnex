# THREATNEX — M16 Content Processing Engine Testing Report

## Summary
- **Branch:** `feat/m16-content-processing` (stacked on `feat/m15-intelligence-search` @ `20f79a4`)
- **Migration Head:** `20261219_0011` (`11` revisions)
- **Overall Result:** **PASS** (all unit, frontend, build, offline DDL, and live Neon `m02-test` migration gates passed)

## Automated QA Results

| Check | Command | Result | Exit Code |
| :--- | :--- | :--- | :--- |
| Backend Lint | `uv run --locked ruff check app alembic tests` | `All checks passed!` | `0` |
| Backend Format | `uv run --locked ruff format --check app alembic tests` | `110 files already formatted` | `0` |
| Backend Unit Suite | `uv run --locked pytest -v -m "not postgres_integration"` | **`128 passed, 1 deselected, 1 warning`** in `9.18s` | `0` |
| Offline Alembic DDL (upgrade) | `uv run --locked alembic upgrade 20261219_0010:20261219_0011 --sql` | Clean SQL, zero double-prefixed `ck_*` names | `0` |
| Offline Alembic DDL (downgrade) | `uv run --locked alembic downgrade 20261219_0011:20261219_0010 --sql` | Clean rollback SQL, policies dropped cleanly | `0` |
| Frontend Typecheck | `npm run typecheck` (`tsc --noEmit`) | Zero errors | `0` |
| Frontend Lint | `npm run lint` (`eslint src tests`) | Zero errors | `0` |
| Frontend Unit Suite | `npm run test` (`vitest run`) | **`15 passed (15)` files, `50 passed (50)` tests** in `11.50s` | `0` |
| Frontend Build | `npm run build` (`tsc --noEmit && vite build`) | `dist/assets/index-CsZi9ygw.js` **`364.11 kB`** (`97.04 kB` gzip) in `1.80s` | `0` |

> Non-blocking warning: `StarletteDeprecationWarning: Using httpx with starlette.testclient is deprecated; install httpx2 instead.` (`fastapi/testclient.py:1`).

## New M16 Test Coverage
- **`backend/tests/test_processing.py` (`6` tests):**
  - Unicode `NFKC` + HTML/control-char cleanup + deterministic `normalized_fingerprint` + false-positive file extension rejection (`.exe`, `.pdf`).
  - Defanged indicator extraction (`hxxps[:]//`, `[.]`, `(.)`, `[@]`) for IPv4 (rejecting `999.1.1.1` and `256.0.0.1`), domains, URLs, MD5/SHA-256 hashes, emails, deduplicated `CVE-*`, and MITRE ATT&CK (`T1059.001`, `T1566`).
  - Original provenance immutability (`title`, `summary`, `canonical_url`, `content_hash`, `published_at`, `source_name_snapshot`, `epistemic_label='source_claim'`) + CVE merge safety.
  - Batch processing idempotency & `processing.run_completed` audit emission.
  - M12 `ingest_source` auto-processing hook (`processing_status='processed'`, `processor_version='m16.1'`).
  - RBAC/CSRF/shared-item guards: viewer `403` on `/run` & `/items/{id}`, missing CSRF `403` on `/preview` & `/run`, analyst `403` on shared item reprocess, analyst own-org reprocess emits `processing.item_processed`.
- **`frontend/tests/ProcessingView.test.tsx` (`3` tests):**
  - Unauthenticated sign-in prompt.
  - Original provenance link rendered with `rel="noopener noreferrer"`; extracted IOCs rendered strictly as defanged plain-text badges (**zero `<a>` tags** wrapping extracted IOCs).
  - Viewer hides `Process Pending` / `Reprocess All` buttons; dry-run preview sends `X-CSRF-Token`.
- **Updated existing tests:** `test_database.py`, `test_system_schema.py`, `test_dashboard_and_settings.py`, `DashboardView.test.tsx` (`20261219_0011`, `11` revisions, `14` ORM tables, `processed_intel_items` / `pending_processing_items`).

## Live Neon `m02-test` Verification
- **Safety Pre-check:** `git check-ignore -v backend/.env.neon-test` (`.gitignore:3:.env.*`), mode `600`, `postgresql+psycopg://`, direct non-pooled host (`-pooler` absent), DB `neondb`, user `neondb_owner` (no secrets or endpoint hostname logged).
- **Server:** `PostgreSQL 18.7 (fc890652) on aarch64-unknown-linux-gnu`
- **Round-Trip:**
  - `alembic current` → `20261219_0010` (`EXIT=0`)
  - `alembic upgrade head` → `20261219_0010 -> 20261219_0011` (`EXIT=0`)
  - `alembic downgrade 20261219_0010` → `20261219_0011 -> 20261219_0010` (`EXIT=0`)
  - `alembic upgrade head` → `20261219_0010 -> 20261219_0011` (`EXIT=0`)
  - `alembic current` → `20261219_0011 (head)` (`EXIT=0`)
- **Live Schema & RLS Inspection:**
  - `TABLE_COUNT: 15` (14 app tables + `alembic_version`).
  - `intelligence_items`: `9` new columns present (`cleaned_text`, `extracted_iocs`, `mitre_techniques`, `normalized_fingerprint`, `normalized_title`, `processed_at`, `processing_status`, `processor_version`, `word_count`); `3` new check constraints (`ck_intelligence_items_normalized_fingerprint_hex`, `ck_intelligence_items_processing_status_valid`, `ck_intelligence_items_word_count_non_negative`); `2` new indexes (`ix_intelligence_items_normalized_fingerprint`, `ix_intelligence_items_processing_status`).
  - `content_processing_runs`: `RLS_FLAGS: (True, True)`; `4` policies (`_delete`, `_insert`, `_read`, `_update`); `6` `ck_*` constraints (mode, status, scanned/processed/failed/duration non-negative); `3` indexes (`ix_content_processing_runs_organization_id`, `ix_content_processing_runs_started_at`, `pk_content_processing_runs`).

## Inherited Open Items
- `NOBYPASSRLS` runtime role & 2-org RLS row-filtering probe: **`BLOCKED`** on Neon `neondb_owner` (`rolbypassrls=True`).
- Live `pg_dump` / `pg_restore`: **`NOT RUN`** (local PG client binaries absent).
- Dev-only npm audit findings `DEP-001`–`DEP-003` (`@vitest/mocker`, `vitest`, `tinypool`): **`OPEN`** (`npm audit fix --force` not run).
