# M44 & M45 — Security Hardening & PWA Release: Testing Report

| Field | Value |
| :--- | :--- |
| **Modules** | M44 (Security Hardening) & M45 (PWA Release) (`P6.6`) |
| **Branch** | `feat/m44-m45-hardening-pwa-release` (stacked on `feat/m42-m43-analytics-notifications` @ `31ef138`) |
| **Schema Head** | `20261219_0032` (`57` live PG 18.7 tables) |
| **Overall Verdict** | **PASS (`238` pytest, `37/37` Vitest files / `109/109` tests, `0` prod npm vulns)** |

## QA Results (all `EXIT=0`)
- **Backend:**
  - `uv run --locked ruff check app alembic tests`: `All checks passed!`
  - `uv run --locked ruff format --check app alembic tests`: `253 files already formatted`
  - `uv run --locked pytest -q -m "not postgres_integration"`: **`238 passed, 1 deselected, 1 warning in 32.22s`**
- **Frontend:**
  - `npm run typecheck`: `0` errors
  - `npm run lint`: `0` errors
  - `npm run test`: **`37/37` files, `109/109` tests passed**
  - `npm run build`: Built in `2.12s`, **zero `>500 kB` warnings**
  - `npm audit --omit=dev`: **`found 0 vulnerabilities`**

## All Vite Production Build Chunks
- `dist/index.html` — `0.99 kB` (`0.49 kB` gzip)
- `dist/assets/index-C7i1Gz9y.css` — `23.54 kB` (`4.92 kB` gzip)
- `dist/assets/p6-analytics-DIO4Z3vn.js` — `4.55 kB` (`1.82 kB` gzip)
- `dist/assets/AuditLogView-D_DRHy-m.js` — `6.92 kB` (`2.41 kB` gzip)
- `dist/assets/p6-notifications-BlANPBCE.js` — `7.23 kB` (`2.23 kB` gzip)
- `dist/assets/UsersManagementView-BBNE-oY1.js` — `8.71 kB` (`2.97 kB` gzip)
- `dist/assets/SchemaInspectorPanel-BDdsYbgM.js` — `8.86 kB` (`2.51 kB` gzip)
- `dist/assets/SettingsView-Bhd-C4un.js` — `9.42 kB` (`2.82 kB` gzip)
- `dist/assets/p6-stix-rdo7kUrg.js` — `11.20 kB` (`3.26 kB` gzip)
- `dist/assets/WorkspaceView-DCHreAmQ.js` — `12.69 kB` (`3.06 kB` gzip)
- `dist/assets/p6-mitre-CVrT0tvC.js` — `13.27 kB` (`3.88 kB` gzip)
- `dist/assets/DashboardView-DF6FOef8.js` — `14.22 kB` (`2.95 kB` gzip)
- `dist/assets/p4-recommender-Cc9XHHNp.js` — `14.83 kB` (`4.07 kB` gzip)
- `dist/assets/p6-ai-BS3M71aL.js` — `16.57 kB` (`4.88 kB` gzip)
- `dist/assets/p6-correlation-B-gfJO0z.js` — `19.02 kB` (`5.42 kB` gzip)
- `dist/assets/p2-reports-DRqzgDUf.js` — `21.47 kB` (`5.65 kB` gzip)
- `dist/assets/p3-hunting-D_TYGWIJ.js` — `24.65 kB` (`6.84 kB` gzip)
- `dist/assets/index-CO9PJV8M.js` — `46.28 kB` (`13.22 kB` gzip)
- `dist/assets/phase3-iocs-ZYKzrBMf.js` — `69.38 kB` (`13.52 kB` gzip)
- `dist/assets/phase3-intel-Bb5YHCu_.js` — `83.97 kB` (`11.98 kB` gzip)
- `dist/assets/phase2-feeds-D3jzXdrf.js` — `96.03 kB` (`17.15 kB` gzip)
- `dist/assets/react-vendor-CI6SGl1L.js` — `223.08 kB` (`69.10 kB` gzip)

## Residual Blockers (Honest Status)
- **`BLK-01`:** `NOBYPASSRLS` runtime DB role & 2-org RLS query probe — **`BLOCKED`** (Neon `neondb_owner` has `rolbypassrls=True`).
- **`BLK-02`:** Live `pg_dump` / `pg_restore` backup & restore check — **`NOT RUN`** (`pg_dump/pg_restore NOT FOUND` locally).
- **`BLK-03`:** Dev-only npm audit advisories (`DEP-001`–`DEP-003`) — **`OPEN`** (`npm audit --omit=dev` reports **`0` production vulnerabilities**; `npm audit fix --force` intentionally not run).
- **`BLK-04`:** `StarletteDeprecationWarning` (`1` warning in pytest output) — **`OPEN` (non-blocking)**.
- **`BLK-05`:** P1 visual screenshots — **`NOT RUN`**.
