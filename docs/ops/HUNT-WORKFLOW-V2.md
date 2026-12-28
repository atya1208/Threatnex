# THREATNEX v2.0.1 — 10-Stage Hunt Workflow & Edge Provenance Contract

Additive contract aligned with [workflow_contract.py](../../backend/app/modules/hunting/workflow_contract.py) and [huntWorkflowContract.ts](../../frontend/src/features/hunting/huntWorkflowContract.ts). Zero PostgreSQL table or `FORCE RLS` policy changes.

---

## 1. Ordered 10-Stage State Machine

1. `hypothesis_framing`
2. `scope_and_window`
3. `collection_and_query`
4. `telemetry_triage`
5. `pivot_and_correlation`
6. `evidence_pinning`
7. `enrichment_verification`
8. `judgment_and_confidence`
9. `detection_and_handoff`
10. `closure_and_retrospective`

### Transition & Gate Rules
- Moves sequentially (`|dst - src| <= 1`). Non-adjacent jumps return **`422`**.
- `viewer` role cannot transition stages (**`403`**).
- Entering `closure_and_retrospective` requires `admin` or `super_admin` (**`403`** otherwise).
- External sharing with `TLP:RED` is hard-blocked (**`422`**).

---

## 2. Edge Provenance Validation Schema

Every grounded hunt-graph edge payload validated by `POST /api/v1/hunting/workflow/validate-edge-provenance` requires:

- `source_type` (non-empty string, e.g., `feed_item`, `ioc`, `certin_advisory`, `catalog_v2`)
- `source_ref` (non-empty ID/reference)
- `observed_at` or `recorded_at` (ISO-8601 timestamp; at least one required)
- `confidence` (`high` | `medium` | `low` | `unassessed`)
- `defanged_indicator` (must NOT start with raw `http://` or `https://`; use `hxxp://`, `hxxps://`, `[.]`, `[@]`)

---

## 3. Endpoints (RBAC & CSRF Enforced)

| Method & Path | Permission | Notes |
| :--- | :--- | :--- |
| `GET /api/v1/hunting/workflow/stages` | `INTEL_READ` (`401` unauth) | Returns ordered stages, confidence tiers, closure & TLP rules |
| `POST /api/v1/hunting/workflow/validate-transition` | `CASES_MANAGE` + CSRF (`403` `viewer`) | Validates stage transition, role gate, and `TLP:RED` block |
| `POST /api/v1/hunting/workflow/validate-edge-provenance` | `CASES_MANAGE` + CSRF (`403` `viewer`) | Rejects ungrounded sources, missing timestamps, or raw URLs (`422`) |
