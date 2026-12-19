# THREATNEX — M24 Threat Actor Intelligence Architecture

## Scope
**M24 (Threat Actor Intelligence)** adds hybrid shared / org-private adversary profiles and provenance-backed attribution evidence links (₹0 budget, zero live network calls, zero extra deps). Malware profiles (**M25**) and Campaign profiles (**M26**) remain deferred.

## Database Schema (`20261219_0019_threat_actor_intelligence.py`)
1. **`threat_actors`** (hybrid shared + org-private, `ENABLE` + `FORCE ROW LEVEL SECURITY`, `4` policies: `read`/`insert`/`update`/`delete`):
   - Fields: `name`, `slug`, `aliases`, `actor_type`, `sophistication`, `primary_motivation`, `suspected_origin`, `target_sectors`, `target_regions`, `mitre_techniques` (`T\d{4}(\.\d{3})?`), `description`, `activity_status`, `first_seen_at`, `last_seen_at`, `attribution_confidence` (`0..100`), `epistemic_label` (default `analyst_assessment`), `classification` (default `tlp_amber`).
   - `9` short-named `ck_*` checks, `2` partial unique slug indexes (`uq_threat_actors_shared_slug`, `uq_threat_actors_org_slug`), `4` lookup indexes.
2. **`threat_actor_evidence`** (hybrid shared + org-private, `ENABLE` + `FORCE ROW LEVEL SECURITY`, `4` policies matching `threat_actors`):
   - Fields: `actor_id` (CASCADE), `evidence_type` (`ioc_link`|`intel_item`|`certin_advisory`|`external_report`|`analyst_note`), optional target FKs (`ioc_id`, `intelligence_item_id`, `certin_advisory_id`, `ON DELETE SET NULL`), `source_name`, `source_reference_url`, `summary`, `confidence` (`0..100`), `epistemic_label` (default `source_claim`), `observed_at`.
   - `6` short-named `ck_*` checks (including `target_fk_consistency` forbidding mismatched FKs while permitting `NULL` on cascade deletion) and `4` lookup indexes.

## Backend (`backend/app/modules/threat_actors/`)
- Normalizes `slug`, deduplicates `aliases`/`target_sectors`/`target_regions`, strictly validates MITRE ATT&CK IDs (`^T\d{4}(\.\d{3})?$`).
- **Strict No-Leak Scoping:** On `POST /{actor_id}/evidence`, if the actor is org-private OR `evidence_type='ioc_link'` OR the linked intel/CERT-In record is org-private, evidence is forced to `organization_id=actor_org_id` even if `is_shared=True` is requested.
- **API (`/api/v1/threat-actors`):** `GET ""` (hybrid list + filters + facets), `GET /{id}` (resolved linked IOC/intel/CERT-In provenance + `has_attribution_evidence` limitation notice when `0` evidence items), `POST ""`, `PATCH /{id}`, `DELETE /{id}`, `POST /{id}/evidence` (M09 static SSRF guard `resolve_dns=False` on `source_reference_url`), `DELETE /{id}/evidence/{evidence_id}`.
- **Audit Events:** `threat_actor.created`, `threat_actor.updated`, `threat_actor.deleted`, `threat_actor.evidence_added`, `threat_actor.evidence_deleted`.
- **Dashboard (`GET /api/v1/dashboard/summary`):** Adds `total_threat_actors` and `active_threat_actors`.

## Frontend (`frontend/src/features/threat-actors/ThreatActorsView.tsx`)
- Protected route `#/threat-actors` with summary KPI cards, filter bar, viewer-hidden Create Actor & Attach Evidence forms, Adversary Directory, and Attribution Evidence Ledger (explicit attribution warning when `0` evidence items exist; linked IOCs strictly non-clickable defanged `<code>` text; safe `http(s)` `rel="noopener noreferrer"` links only for report references).
