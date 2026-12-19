# THREATNEX — M26 Campaign Intelligence Architecture

## Scope
**M26 (Campaign Intelligence)** adds hybrid shared / org-private campaign tracking with chronological kill-chain timelines and provenance-backed entity links across Threat Actors (`M24`), Malware Families (`M25`), IOCs (`M19`), Intel Items (`M12/M16`), CERT-In Advisories (`M13`), External Reports, and Analyst Notes (₹0 budget, zero live network calls, zero extra deps). Vulnerability Intelligence (**M27**), MITRE ATT&CK Mapping (**M28**), and Threat Graph (**M29**) remain deferred.

## Database Schema (`20261219_0021_campaign_intelligence.py`)
1. **`campaigns`** (hybrid shared + org-private, `ENABLE` + `FORCE ROW LEVEL SECURITY`, `4` policies: `read`/`insert`/`update`/`delete`):
   - Fields: `name`, `slug`, `aliases`, `campaign_type`, `status`, `objective`, `description`, `target_sectors`, `target_regions`, `cve_ids` (`CVE-YYYY-NNNN+`), `mitre_techniques` (`T\d{4}(\.\d{3})?`), `first_observed_at`, `last_observed_at`, `confidence` (`0..100`), `epistemic_label`, `classification`.
   - `8` short-named `ck_*` checks (incl. `observed_window_valid`), `2` partial unique slug indexes (`uq_campaigns_shared_slug`, `uq_campaigns_org_slug`), `3` lookup indexes.
2. **`campaign_links`** (hybrid shared + org-private, `ENABLE` + `FORCE ROW LEVEL SECURITY`, `4` policies matching `campaigns`):
   - Fields: `campaign_id` (CASCADE), `link_type` (`threat_actor_link`|`malware_link`|`ioc_link`|`intel_item`|`certin_advisory`|`external_report`|`analyst_note`), `kill_chain_phase` (15 values incl. `unspecified`), optional target FKs (`threat_actor_id`, `malware_id`, `ioc_id`, `intelligence_item_id`, `certin_advisory_id`, `ON DELETE SET NULL`), `source_name`, `source_reference_url`, `summary`, `confidence` (`0..100`), `epistemic_label`, `event_at`.
   - `7` short-named `ck_*` checks (incl. `target_fk_consistency` supporting `ON DELETE SET NULL`) and `6` lookup indexes (incl. `ix_campaign_links_timeline`).

## Backend (`backend/app/modules/campaigns/`)
- Reuses M24 `normalize_slug`, `normalize_string_list`, and `validate_mitre_techniques`; adds `validate_cve_ids`, observed-window check (`last_observed_at >= first_observed_at`), and chronological timeline sorting (dated `event_at` ascending first, null `event_at` last).
- **Strict No-Leak Scoping:** Linking an org-private campaign, `ioc_link`, or org-private actor/malware/intel/CERT-In record forces link `organization_id=actor_org_id` even if `is_shared=True` is requested.
- **API (`/api/v1/campaigns`):** `GET ""` (hybrid list + filters + facets), `GET /{id}` (timeline-ordered links + `by_link_type`/`by_kill_chain_phase` + `has_campaign_evidence` limitation notice), `POST ""`, `PATCH /{id}`, `DELETE /{id}`, `POST /{id}/links` (M09 static SSRF guard `resolve_dns=False` on `source_reference_url`), `DELETE /{id}/links/{link_id}`.
- **Audit Events:** `campaign.created`, `campaign.updated`, `campaign.deleted`, `campaign.link_added`, `campaign.link_deleted`.
- **Dashboard (`GET /api/v1/dashboard/summary`):** Adds `total_campaigns` and `active_campaigns`.

## Frontend (`frontend/src/features/campaigns/CampaignsView.tsx`)
- Protected route `#/campaigns` with summary KPI cards, filter bar, viewer-hidden Create Campaign & Attach Timeline Link forms, Campaign Directory, and Chronological Kill-Chain Timeline panel (empty-evidence warning, non-clickable defanged IOCs, safe `http(s)` `rel="noopener noreferrer"` links).
