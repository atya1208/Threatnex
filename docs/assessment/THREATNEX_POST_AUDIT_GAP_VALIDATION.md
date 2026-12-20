# THREATNEX — Post-Audit Gap Validation & Development Readiness Report

| Field | Value |
| :--- | :--- |
| **Assessment Date** | `2026-12-20` |
| **Task Type** | **READ-ONLY** Post-Audit Gap Validation (zero code, DB, dependency, or Git mutations) |
| **Baseline Audit** | `THREATNEX Complete Project Status Audit` (`2026-12-20`) |
| **Repository Root** | `/home/atyanand/Downloads/threatnexf/THREATNEX-Codespaces-Bootstrap-v0.2.2/threatnex` |
| **Remote** | `https://github.com/atya1208/Threatnex.git` |
| **Branch / HEAD** | `main` @ `142d8bbbb3d934f4d2a3fa7d29b7ac47022fe4c8` (`tag: v1.1.0`, matches `origin/main`) |
| **Working Tree** | Clean (`## main...origin/main`, zero uncommitted changes prior to this report) |

---

## 1. Executive Summary

This assessment validates the 10 findings from the previous project status audit against the **live repository** (`main @ 142d8bb`, unchanged since the audit) and inspects actual backend, frontend, security, and deployment code from a CTI analyst and DevSecOps perspective.

- **All 10 prior audit findings remain unresolved** — primarily operational, runtime verification, and baseline-document items (`BLK-01`, `BLK-02`, `BASE-01`, `DEPLOY-01`, `SCHED-01`, `PWA-01`, `SEC-01`, `INTEL-01`, `AI-01`, `DEP-01..03`). None were fabricated; all were confirmed by read-only inspection.
- **8 genuine new confirmed gaps** were discovered by reading the actual code, including **2 P1 deployment/multi-tenant bugs** (`GAP-01` env-var mismatch between `DEPLOYMENT-ZERO-COST.md` and `config.py`; `GAP-02` shared-feed duplicate polling inside M47's per-org loop) and **1 P1 reverse-proxy rate-limiting risk** (`GAP-03`).
- **Core product verdict:** Preserve the existing THREATNEX Modular Monolith (`M01–M47`, `58` PG 18.7 tables, `33` Alembic revisions). Do **not** rewrite architecture; close the `P0`/`P1` operational and correctness bugs first before expanding CTI features.

---

## 2. Current Git Baseline

- **Repository Root:** `/home/atyanand/Downloads/threatnexf/THREATNEX-Codespaces-Bootstrap-v0.2.2/threatnex`
- **Current Branch:** `main` (tracking `origin/main`, clean working tree)
- **HEAD Commit:** `142d8bbbb3d934f4d2a3fa7d29b7ac47022fe4c8` (`feat(m47): merge Zero-Infra CLI Scheduler and zero-cost deployment runbook into main`)
- **Remote Sync (`git ls-remote origin`):**
  - `142d8bbbb3d934f4d2a3fa7d29b7ac47022fe4c8  refs/heads/main` (exact match)
  - `ce25384e142cdadecbc9b9b15cddeb0d7a1c345c  refs/tags/v1.1.0`
- **Change Since Previous Audit:** None — identical HEAD, tags, and clean working tree.

---

## 3. Previous Audit Findings — Validation

| ID | Prior Status | Current Status | Exact Read-Only Verification Evidence | Remaining Action |
| :--- | :--- | :--- | :--- | :--- |
| **BLK-01** | Blocked | **Unresolved** | Runtime `threatnex_app` `NOBYPASSRLS` 2-org probe not executed; Neon `neondb_owner` has `rolbypassrls=True`. Probe script exists at `scripts/verify_rls_and_backup.sh`. | Provision `threatnex_app` (`NOBYPASSRLS`) role on Neon & run `--rls-probe` against disposable DB. |
| **BLK-02** | Not Run | **Unresolved** | `command -v psql`, `pg_dump`, `pg_restore` all returned `MISSING` on this Ubuntu host. | Install `postgresql-client` (`sudo apt-get install -y postgresql-client`) & run `--backup-probe`. |
| **BASE-01** | Missing | **Unresolved** | `find /home/atyanand/Downloads/threatnexf -maxdepth 4 -iname "*.docx"` returned **0 files**. | Locate/restore `v1.0`, `v1.1_Consolidated`, and `v1.2_Product_Expansion` `.docx` baselines. |
| **DEPLOY-01** | Pending | **Unresolved** | No live HTTPS deployment verified. Also **confirmed env-var mismatch** (`GAP-01` below) in `docs/DEPLOYMENT-ZERO-COST.md`. | Fix `DEPLOYMENT-ZERO-COST.md` env vars first, then deploy FastAPI + Vite PWA over HTTPS. |
| **SCHED-01** | Pending | **Unresolved** | `ls /etc/systemd/system/threatnex*` → `NO threatnex systemd units installed`. Templates exist in `deploy/systemd/`. | Install units on target host, test `--dry-run`, and fix `GAP-02` shared-feed loop first. |
| **PWA-01** | Unverified | **Partially Verified (Assets Only)** | `frontend/public/{manifest.webmanifest,sw.js,icons/threatnex-icon.svg}` present; `sw.js` safely bypasses `/api/` and non-GET requests. Real-browser install/Lighthouse E2E not run; missing raster PNG icons (`GAP-04`). | Add `192x192` + `512x512` PNG icons & run Chrome Lighthouse PWA audit. |
| **SEC-01** | Pending | **Unresolved** | `command -v zap.sh` / `zaproxy` → `NOT_INSTALLED`; no live HTTPS deployment exists to scan. | Run OWASP ZAP baseline scan once live HTTPS staging URL exists. |
| **INTEL-01** | Partial Starter | **Unresolved** | `backend/app/modules/mitre/catalog_seed.py` contains **15 tactics (`TA*`) and 22 techniques (`T*`)** only. `stix_importer.py` exists but has not been run against a full ATT&CK STIX bundle. | Import full Enterprise ATT&CK STIX JSON offline and verify sub-techniques. |
| **AI-01** | Unverified | **Unresolved** | `command -v ollama` → `NOT_INSTALLED`. Unit tests use `httpx.MockTransport` only. | Optional: install Ollama locally and run live smoke test against `M39`. |
| **DEP-01–03** | Open (Dev-only) | **Unresolved (Confirmed Dev-Only)** | `npm audit --omit=dev` → **`0` vulnerabilities**; full `npm audit` → **`3` dev-only (`moderate: 1, critical: 2`)** in `['@vitest/mocker', 'tinypool', 'vitest']`. | Track Vitest upgrade cleanly; **do not** run `npm audit fix --force`. |

---

## 4. Newly Discovered Functional & Technical Gaps

| ID | Module | Category | Classification | Exact Reference | Evidence & Impact | Priority | Recommended Improvement | Acceptance Criteria |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **GAP-01** | M47 / M03 / M09 | Deployment / Config | **Confirmed Gap (Bug)** | `docs/DEPLOYMENT-ZERO-COST.md:68-71`; `backend/app/core/config.py:112,116,119`; `backend/app/modules/auth/router.py:163,194,213`; `backend/app/modules/security/headers.py:38` | Runbook instructs `THREATNEX_ENV=production`, `CORS_ORIGINS=...`, and `SESSION_COOKIE_SECURE=true`. **Actual code:** `Settings.env` is `Literal["dev", "test", "prod"]` (rejects `production` at startup!), `cors_origins` expects `THREATNEX_CORS_ORIGINS` (no `AliasChoices`), and `SESSION_COOKIE_SECURE` does not exist (`secure` derives strictly from `settings.env == "prod"`). Following the runbook verbatim breaks startup or leaves cookies/HSTS misconfigured. | **P1** | Update `DEPLOYMENT-ZERO-COST.md` (and/or add safe `AliasChoices` for `CORS_ORIGINS` if desired) to match `THREATNEX_ENV=prod` and `THREATNEX_CORS_ORIGINS`. Remove phantom `SESSION_COOKIE_SECURE`. | A fresh startup using the exact documented env table boots cleanly with `Secure` cookies and `Strict-Transport-Security` header enabled. |
| **GAP-02** | M47 / M12 | Multi-Tenancy / Scheduler | **Confirmed Gap (Bug)** | `backend/app/cli/scheduler.py:105-115,212` | `_due_sources()` selects `IntelligenceSource.organization_id.is_(None)` inside the per-org loop. With `N > 1` organizations, shared global feeds are polled repeatedly (once per org), wasted quota, and under `NOBYPASSRLS` non-admin context may fail RLS writes or attribute audit logs to an arbitrary org. | **P1** | Separate shared (`organization_id IS NULL`) feeds into a single dedicated pass (or require explicit `--include-shared` flag) and keep per-org loop strictly `organization_id == org.id`. | Unit test with 2 orgs + 1 shared feed verifies shared feed is ingested **at most once** per scheduler run. |
| **GAP-03** | M09 / Deploy | Security / Scalability | **Potential Risk** | `backend/app/modules/security/rate_limit.py:50,108-111` | `SlidingWindowRateLimiter` stores buckets in an **in-process `dict`** and `default_client_key()` uses `request.client.host` without trusted-proxy handling. Behind Render/Fly.io/Caddy/Nginx, all analysts can collapse into one shared proxy IP (causing false `429` lockouts) and restarts reset counters. | **P1** | Add explicit opt-in `THREATNEX_TRUST_PROXY_HEADERS` (default `false`) parsing rightmost trusted `X-Forwarded-For` hop when deployed behind a reverse proxy. Document single-worker constraint for ₹0 free tier. | Test verifies spoofed `X-Forwarded-For` is ignored when flag is `false`, and real client IP is extracted when behind a configured trusted proxy. |
| **GAP-04** | M45 | PWA / Usability | **Confirmed Gap** | `frontend/public/manifest.webmanifest:9-16` | Manifest declares only one SVG icon (`sizes: "any"`). Chromium/Android PWA install prompts and splash screens commonly require raster `192x192` and `512x512` PNG icons. | **P2** | Generate local `192x192` and `512x512` PNG icons (no external CDN) and list them in `manifest.webmanifest` + `sw.js` `SHELL_ASSETS`. | Chrome DevTools Application tab reports zero manifest icon warnings and install prompt eligible. |
| **GAP-05** | M46 | Detection Engineering | **Confirmed Gap** | `backend/app/modules/detections/validator.py:16-41` | `validate_rule_syntax_static()` only checks substring presence (`rule `, `title:`, `alert `, `\|`) and counts `{` vs `}`. It does not catch invalid YAML indentation in Sigma, unclosed quotes in YARA, or offer downloadable `.yar`/`.yml`/`.rules` export. | **P2** | Add stricter pure-Python static checks (quote/brace scanner, required Sigma `logsource:`/`level:` fields) and a safe single-rule plain-text download endpoint/button with `Content-Disposition: attachment`. | Invalid Sigma/YARA fixtures surface actionable warnings; exported rules download safely as plain text. |
| **GAP-06** | M19 / M20 | CTI Workflow (File Hashing) | **Confirmed Gap** | `backend/app/modules/iocs/`, `backend/app/modules/ioc_imports/` (no `UploadFile`/`hashlib` workflow) | Analysts can paste pre-computed MD5/SHA-1/SHA-256 strings, but there is **no client-side browser file-hasher** (Web Crypto API / pure JS) to drop a suspicious file locally and compute its hashes without uploading raw malware to the server. | **P2** | Add a zero-upload, browser-side SHA-256 (and SHA-1/MD5 if desired) file-hash calculator directly inside `IocManagerView` that populates the IOC form without ever transmitting file bytes to the backend. | Dropping a local test file computes exact SHA-256 in browser memory, triggers zero network upload, and prefills the create-IOC form. |
| **GAP-07** | M28 | CTI Data Completeness | **Confirmed Gap** | `backend/app/modules/mitre/catalog_seed.py` (`15` tactics, `22` techniques) | Starter catalog is intentionally tiny (22 techniques out of 600+ Enterprise ATT&CK techniques/sub-techniques). Mapping real incidents requires importing the full offline STIX bundle via `stix_importer.py`. | **P2** | Document & test an end-to-end offline import command using an official Enterprise ATT&CK STIX 2.1 JSON file and verify UI search/pagination performance with 600+ rows. | Importing official STIX JSON succeeds idempotently and `MitreExplorerView` filters/paginates smoothly. |
| **GAP-08** | M40 | STIX 2.1 Interoperability | **Confirmed Gap** | `backend/app/modules/stix_taxii/stix_codec.py:50-243` | Exports `indicator`, `threat-actor`, `malware`, `campaign`, `vulnerability`, `relationship`, and `report`, but omits `attack-pattern` (from M28 mappings), `identity`, and formal STIX `marking-definition` TLP objects. | **P2** | Add optional `attack-pattern` and `marking-definition` (TLP 2.0) serialization in `stix_codec.py` with unit test round-trip. | Exported STIX bundles include TLP marking references and ATT&CK `attack-pattern` SDOs when present. |

---

## 5. Security & Data Integrity Assessment

- **Verified Strengths (from prior audit & current inspection):**
  - `ENABLE` + `FORCE ROW LEVEL SECURITY` across tenant-scoped tables (`58` tables, `33` Alembic revisions).
  - Zero `innerHTML`/`dangerouslySetInnerHTML` in `frontend/src/`; `localStorage` used strictly for theme preference only.
  - `0` production runtime npm vulnerabilities (`npm audit --omit=dev`).
  - `sw.js` explicitly bypasses `/api/`, non-GET, and cross-origin requests.
  - `sanitize_error()` in `backend/app/cli/scheduler.py` strips URL `user:pass@` userinfo and `Bearer`/key-value tokens.
- **Confirmed Security / Integrity Risks Requiring Closure:**
  1. **`BLK-01` (P0):** Live 2-org RLS isolation has **not** yet been proven under a `NOBYPASSRLS` login role.
  2. **`BLK-02` (P0):** Backup/restore (`pg_dump`/`pg_restore`) has **not** yet been exercised on real PostgreSQL data.
  3. **`GAP-01` (P1):** Runbook `THREATNEX_ENV=production` / `SESSION_COOKIE_SECURE` mismatch risks failed boot or misconfigured `Secure`/HSTS settings.
  4. **`GAP-03` (P1):** Reverse-proxy client-IP collapsing in `SlidingWindowRateLimiter`.

---

## 6. CTI Analyst Workflow Assessment (16 Dimensions)

| Dimension | Status | Assessment |
| :--- | :--- | :--- |
| 1. IOC investigation & enrichment | Good | M19–M23 provide structured validation, passive enrichment, 24h cache, and offline explainable risk scoring. |
| 2. IP, domain, URL, hash & file analysis | **Gap (`GAP-06`)** | String IOCs are strong; local file drop → hash calculation is missing. |
| 3. Multi-source correlation | Good | M17 (doc dedup) + M29 (cross-entity provenance graph) work cleanly without Neo4j. |
| 4. Threat actor & campaign attribution | Good | M24–M26 preserve attribution evidence ledger and chronological kill-chain timeline. |
| 5. MITRE ATT&CK mapping & evidence | **Partial Data (`GAP-07`)** | Schema & UI (`M28`) work with 409 duplicate guard, but starter data has only 15 tactics / 22 techniques. |
| 6. Threat Hunting Room & pivots | Good | M30–M35 (`P3`) include persisted SVG graph (`HuntGraphCanvas`), `execute_local_pivot`, and recommended next steps. |
| 7. Timeline & evidence provenance | Good | Immutable provenance snapshots (`M18`) + `hunt_timeline_events` (`M34`). |
| 8. Confidence scoring & reliability | Good | Admiralty tiers (`A–F`), `unknown`/`None` when insufficient evidence, confidence cap `<= 90`. |
| 9. Notes, cases & org isolation | **Blocked Gate (`BLK-01`)** | Strong DDL & app-level tenant binding; live `NOBYPASSRLS` 2-org probe still required. |
| 10. Report quality & export accuracy | Good (unverified visually) | Real `python-docx` + `reportlab` + HTML (`M36–M37`); complex multi-page PDF/DOCX visual spot-check recommended. |
| 11. Provider adapters, quotas & freshness | Good (mock-tested) | `P5` tracks env-var secret refs, daily quota, health summary; needs live network validation post-deploy. |
| 12. Detection engineering & rules | **Partial (`GAP-05`)** | M46 CRUD + RBAC + plain-text safety work well; static syntax validation is minimal and rule file export is absent. |
| 13. STIX/TAXII ingestion & export | **Partial (`GAP-08`)** | Core SDOs + TAXII SSRF guard work; missing `attack-pattern` / TLP `marking-definition` objects. |
| 14. Local AI integration | Unverified (`AI-01`) | Off by default, consent & TLP gates intact; live Ollama untested. |
| 15. Dashboard & usability | Good | Clean KPIs, Ctrl+K `CommandPalette`, lazy routes, reduced-motion `SnowCanvas`. |
| 16. Security, scalability & maintainability | **Gaps (`GAP-01/02/03`)** | Clean Modular Monolith; fix env-var docs, shared-feed scheduler loop, and proxy-aware rate limiting before live traffic. |

---

## 7. Top 10 Priority Improvements (Sequence by Risk & Dependency)

1. **[P0] `BLK-01`** — Provision `threatnex_app` (`NOBYPASSRLS`) role & pass live 2-org RLS probe (`M04`, `M08`).
2. **[P0] `BLK-02`** — Install `postgresql-client` & pass `pg_dump`/`pg_restore` probe (`M02`).
3. **[P1] `GAP-01`** — Fix `THREATNEX_ENV=prod`, `THREATNEX_CORS_ORIGINS`, and remove phantom `SESSION_COOKIE_SECURE` in `docs/DEPLOYMENT-ZERO-COST.md` (`M47`).
4. **[P1] `GAP-02`** — Fix shared-feed (`organization_id IS NULL`) duplicate polling in `backend/app/cli/scheduler.py` (`M47`).
5. **[P1] `GAP-03`** — Add opt-in trusted-proxy client-IP handling to `SlidingWindowRateLimiter` (`M09`).
6. **[P1] `DEPLOY-01` & `SCHED-01`** — Deploy HTTPS staging/prod (FastAPI + Vite PWA) & enable `threatnex-scheduler.timer`.
7. **[P2] `GAP-04` & `PWA-01`** — Add raster `192x192`/`512x512` PNG icons & run Chrome Lighthouse PWA audit (`M45`).
8. **[P2] `SEC-01`** — Run OWASP ZAP baseline scan against live HTTPS deployment (`M44`).
9. **[P2] `GAP-06` & `GAP-05`** — Add zero-upload browser file-hasher (`M19`) and rule file download + stricter static validation (`M46`).
10. **[P2] `GAP-07` & `GAP-08`** — Verify full offline MITRE ATT&CK STIX import (`M28`) and add `attack-pattern`/TLP `marking-definition` export (`M40`).

*(Low-priority/non-blocking: `BASE-01` restore missing `.docx` baselines, `AI-01` live Ollama smoke test, `DEP-01..03` dev-only Vitest upgrades without `--force`.)*

---

## 8. Recommended Development Sequence

1. **Wave A — Production Safety Gate (Zero feature creep):** Close `BLK-01`, `BLK-02`, `GAP-01`, `GAP-02`, `GAP-03`.
2. **Wave B — Live Deployment & External Verification:** Execute `DEPLOY-01`, `SCHED-01`, `GAP-04` + `PWA-01`, `SEC-01`.
3. **Wave C — Analyst Productivity & Interoperability Polish:** Implement `GAP-06` (browser file hashing), `GAP-05` (detection export/validation), `GAP-07` (full ATT&CK import test), `GAP-08` (STIX TLP/`attack-pattern`), plus optional `AI-01`.

---

## 9. Unverified Areas & Limitations

- **Read-only boundary:** No test suite was re-executed against live databases, no packages were installed, and no external network scans were run. Test counts (`247` pytest, `111/111` vitest) reflect the accepted `v1.1.0` baseline recorded in repository docs/Git tags.
- **Missing `.docx` roadmaps (`BASE-01`):** Requirements comparison against original `.docx` prose could not be performed directly.
- **No live HTTPS host, `postgresql-client`, `ollama`, or `zaproxy` present** in this local Ubuntu environment.

---

**STOP:** Read-only assessment complete. Awaiting explicit owner approval before any implementation, fixes, commits, or deployments.
