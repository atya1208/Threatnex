# THREATNEX `v1.4` End-to-End Acceptance Checklist
**Scenario:** India-Priority Phishing Campaign (`P1_INDIA`) — synthetic non-sensitive walkthrough (`portal-verify[.]example`, RFC 5737 `198.51.100.42`).  
**Baseline:** `main` @ `e273321` (`v1.4.2`), Alembic head `20261225_0042` (zero schema changes required for `v1.4.x`).

## 10-Step Operator Checklist

1. **Create `P1_INDIA` PIR/RFI (`M48`)**
   - In `#/requirements`, create a `critical` PIR with `geo_tier = P1_INDIA`.
   - Confirm `viewer` cannot create/edit/delete (`403`) and missing CSRF returns `403`.
2. **Register Crown-Jewel Asset (`M50`)**
   - In `#/assets`, register `portal-verify.example` as `P1_INDIA` / `critical`.
3. **Run Watchlist Match & Verify RBAC (`v1.4.2`)**
   - Run `POST /api/v1/assets/match` with `candidates: ["portal-verify.example"]` and valid `X-CSRF-Token`.
   - Confirm `viewer` receives `403` and missing CSRF returns `403`.
4. **Triage Queue & SLA Aging (`v1.3.2`)**
   - Check `GET /api/v1/assets/hits/summary` shows `p1_india_count` and stale SLA counts when aged.
   - Transition hit `new → triaging`.
5. **Promote Hit to Hunting Room (`M30–M35`)**
   - Click **Promote to Hunt** (`POST /api/v1/assets/hits/{id}/promote-to-hunt`).
   - Confirm duplicate promotion returns `409 Conflict` and `reuse_existing=true` returns the existing `hunt_case_id`.
6. **Evidence-Grounded AI Assessment (`v1.2.3–v1.2.6`)**
   - Run assessment using `offline_deterministic` (no paid API required).
   - Confirm IOC stays defanged (`hxxp://portal-verify[.]example`), `geo_tier = P1_INDIA`, attribution caveat explicitly states IP geolocation alone does not confirm targeting, and `intelligence_gaps` are listed.
   - Confirm `TLP:RED` input is hard-blocked from external AI providers.
7. **Report Studio Approval & Immutability (`v1.2.5`)**
   - Draft report from hunt/assessment, move `draft → reviewed → approved`.
   - Confirm editing or re-approving an `approved` report returns `409 Conflict`.
8. **STIX 2.1 / TAXII 2.1 Export Security (`v1.4.1`)**
   - In `#/stix-taxii`, verify **Include TLP:AMBER (with consent)** defaults unchecked.
   - Confirm `viewer` cannot export (`403`) and `include_red=true` returns `403`.
   - Export default bundle: verify `TLP:RED` and `TLP:AMBER` are excluded, `private` records are excluded, and `X-Threatnex-Excluded-TLP` / `X-Threatnex-Excluded-Visibility` headers match.
   - Re-export with `include_amber=true`: verify TLP 2.0 `marking-definition` objects appear and `TLP:RED` remains excluded.
9. **Shift Handover Sign-Off & Carryover (`v1.3.3`)**
   - In `#/handovers`, create and sign off shift handover; verify `geo_tier_summary.P1_INDIA >= 1`.
   - Confirm editing signed-off handover returns `409 Conflict`.
   - Carry over into next shift draft (`carried_over_from_id`); confirm duplicate carryover returns `409 Conflict`.
10. **Scheduler Health, Backoff & Live PG Probe (`v1.3.4` + `v1.4.3`)**
    - Confirm `#/sources` displays the **Scheduler Health** strip and `Backing off (N)` badge on failing sources with redacted `last_error`.
    - Run the automated acceptance suite:
      ```bash
      cd backend && .venv/bin/pytest -q tests/test_campaign_e2e_v14.py
      ```
    - *(Optional, live PostgreSQL only)* Run the opt-in RLS & advisory-lock probe:
      ```bash
      cd backend && THREATNEX_RUN_LIVE_PG_PROBE=1 THREATNEX_LIVE_PG_URL="postgresql+psycopg://..." \
        .venv/bin/pytest -v tests/test_live_pg_rls_v14.py
      ```
