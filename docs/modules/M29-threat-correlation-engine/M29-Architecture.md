# M29 — Threat Correlation Engine: Architecture Brief

| Field | Value |
| :--- | :--- |
| **Module** | M29 — Threat Correlation Engine (`P6.2`, final Phase 3 module) |
| **Branch** | `feat/m29-threat-correlation-engine` (stacked on `feat/m28-mitre-attack-explorer` @ `d88e011`) |
| **Migration** | `20261219_0029_threat_correlation_engine.py` (`TABLE_COUNT: 49 -> 51`) |
| **Detector Version** | `m29.1` (deterministic offline bucketed engine) |
| **Dependencies** | Zero new Python or npm dependencies (native React SVG graph; no Neo4j/Cytoscape) |

## 1. Boundary & Reuse Guarantees
- Preserves M17 `intelligence_correlations` for document-to-document deduplication.
- Reuses existing M24 (`threat_actor_evidence`), M25 (`malware_references`), M26 (`campaign_links`), M27 (`vulnerability_links`), and M28 (`mitre_mappings`) tables without duplicating or dropping them.
- Escalation creates real `hunt_cases`, `hunt_nodes` (`mitre_technique` mapped safely to `custom_artifact`), `hunt_edges`, and `hunt_timeline_events` via M30–M35 Hunting Room models.

## 2. Database Schema & Hybrid Multi-Tenancy (`20261219_0029`)

Both new tables enforce `ENABLE ROW LEVEL SECURITY` + `FORCE ROW LEVEL SECURITY` with four explicit hybrid policies (`_read`, `_insert`, `_update`, `_delete`):

1. **`entity_correlations`** (`CK=13`, `DBL_CK=0`)
   - Canonical unordered pair key `left_entity_key < right_entity_key` (`<entity_type>:<uuid_or_technique_id>`) prevents self-links and reversed `(B, A)` duplicates.
   - `ioc_never_shared` check constraint enforces `organization_id IS NOT NULL` whenever either side is `ioc` — preventing IOC leakage even at the SQL layer.
   - Defanged indicator label snapshots (`left_label_snapshot`, `right_label_snapshot`).
   - Relation types: `direct_evidence`, `shared_ioc`, `shared_cve`, `shared_mitre_overlap`, `shared_intel_item`, `shared_certin_advisory`, `co_referenced`, `analyst_linked`.
   - `correlation_score` in `0.0..1.0`, transparent JSONB `match_reasons` and `provenance_refs`, `review_status` (`auto_detected|confirmed|dismissed`), `epistemic_label` (`observed_fact|source_claim|analyst_assessment|hypothesis|not_established`), `detector_version='m29.1'`.
   - Partial unique indexes: `uq_entity_corr_shared_pair` and `uq_entity_corr_org_pair`.
   - Lookup indexes: `ix_entity_corr_left_key`, `ix_entity_corr_right_key`, `ix_entity_corr_relation_type`, `ix_entity_corr_review_status`, `ix_entity_corr_org_score`.

2. **`entity_correlation_runs`** (`CK=8`, `DBL_CK=0`)
   - Records `scope` (`org|all`), `status` (`ok|error`), `entities_scanned`, `links_created`, `links_updated`, `direct_links_found`, `derived_links_found`, `duration_ms`, and truncated/redacted `error_message`.
   - Lookup indexes: `ix_entity_corr_runs_org_started`, `ix_entity_corr_runs_status`.

## 3. Backend Module (`backend/app/modules/threat_correlation/`)

- **`engine.py`**: Pure deterministic offline correlation engine using bucketed inverted indexes:
  - Tier 1 **`direct_evidence` (`0.85–0.95`)**: Mirrors M24–M28 explicit provenance links preserving `source_name` and `epistemic_label`.
  - Tier 2 **Derived overlaps (`epistemic_label='hypothesis'`)**: `shared_ioc` (`0.75`), `shared_cve` (`0.65`), `shared_intel_item`/`shared_certin_advisory` (`0.55`), `shared_mitre_overlap` (`>= 2` shared techniques, `0.40–0.65`), with explicit non-causation `limitations` text.
  - Strict cross-org isolation (`resolve_pair_org_id` rejects `org_A ↔ org_B` and forces IOC pairs org-private).
  - Bounded neighborhood BFS traversal (`depth` `1|2`, `max_nodes` `1..50`, `truncated` flag).
- **`service.py`**: Idempotent upsert preserving analyst `confirmed`/`dismissed` review status and `analyst_assessment` epistemic upgrade on re-run; manual link creation with M09 static SSRF guard (`resolve_dns=False`); hybrid RBAC review mutation; `escalate_correlation_to_hunt()` seeding real Hunting Room graph rows.
- **`router.py`** (mounted at `/api/v1/threat-correlation`, `enforce_csrf=True` on all mutations):
  - `POST /run` (`CASES_MANAGE`, `analyst` org-only, `admin` `org|all`, audit `threat_correlation.run_completed`)
  - `GET /runs` (`INTEL_READ`)
  - `GET /neighborhood` (`INTEL_READ`, bounded BFS)
  - `GET ""` (`INTEL_READ`, filters + facets)
  - `POST /manual` (`CASES_MANAGE`, SSRF guard, no-leak scoping, audit `threat_correlation.manual_linked`)
  - `PATCH /{id}/review` (`CASES_MANAGE`, hybrid RBAC, audit `threat_correlation.reviewed`)
  - `POST /{id}/escalate-to-hunt` (`CASES_MANAGE`, audit `threat_correlation.escalated_to_hunt`)
- **Dashboard Hook**: `GET /api/v1/dashboard/summary` returns `total_entity_correlations` and `confirmed_entity_correlations`.

## 4. Frontend UI (`frontend/src/features/threat-correlation/ThreatCorrelationView.tsx`)

- Lazy route `#/threat-correlation` under `Analysis` group in `App.tsx` (automatically indexed in Ctrl+K `CommandPalette` alongside `#/mitre`), emitted as dedicated Vite chunk `p6-correlation`.
- KPI strip, honest **Analytical Hypothesis Notice** banner, and viewer read-only gating.
- **Correlation Ledger tab:** filters, collapsible Manual Entity Link form, non-clickable defanged `<code>` IOC values, transparent `match_reasons` / `provenance_refs`, safe `rel="noopener noreferrer"` links only on `reference_url`, Confirm/Dismiss, and Escalate to Hunt (`#/hunting-room`).
- **Neighborhood Explorer tab (Pure React SVG):** radial graph (`<= 50` nodes, `truncated` warning) with solid lines for direct/confirmed/analyst links and dashed amber lines for derived hypothesis overlaps, plus keyboard-accessible node list fallback.
