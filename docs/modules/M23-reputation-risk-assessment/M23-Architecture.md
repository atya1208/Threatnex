# THREATNEX — M23 Reputation & Risk Assessment Architecture

## Scope
**M23 (Reputation & Risk Assessment)** provides a 100% deterministic, offline, explainable risk-scoring and reputation-recording engine (`ASSESSMENT_VERSION = "m23.1"`, ₹0 budget, zero live network/AI calls, zero extra deps). Threat Actor / Malware / Campaign profiles remain deferred to **M24–M26**.

## Database Schema (`20261219_0018_reputation_risk_assessment.py`)
1. **`ioc_reputation_results`** (strictly org-private, `ENABLE` + `FORCE ROW LEVEL SECURITY`, policy `ioc_reputation_results_tenant_isolation` `FOR ALL`):
   - Fields: `provider` (`internal_intel_sightings`|`certin_crossref`|`enrichment_signals`|`public_blocklist_note`|`manual_provider_report`), `verdict` (`malicious`|`suspicious`|`benign`|`unknown`|`unavailable`), `provider_score` (`NULL OR 0..100`), `confidence` (`0..100`), `source_reference_url`, `evidence_summary`, `raw_signals` (`JSONB`), `limitations`, `epistemic_label` (default `source_claim`), `checked_at`, `expires_at`.
   - `5` short-named `ck_*` checks and `3` indexes (`ix_ioc_rep_results_org_ioc_checked`, `ix_ioc_rep_results_ioc_prov_checked`, `ix_ioc_rep_results_verdict`).
2. **`ioc_risk_assessments`** (strictly org-private, `ENABLE` + `FORCE ROW LEVEL SECURITY`, policy `ioc_risk_assessments_tenant_isolation` `FOR ALL`):
   - Fields: `assessment_version` (`m23.1`), `risk_band` (`critical`|`high`|`medium`|`low`|`unknown`), `risk_score` (check `(risk_band = 'unknown' AND risk_score IS NULL) OR (risk_band <> 'unknown' AND risk_score >= 0 AND risk_score <= 100)`), `confidence` (`0..100`), `data_completeness` (`complete`|`partial`|`insufficient`), `epistemic_label` (default `hypothesis`), `signals` (`JSONB`), `limitations` (`JSONB`), `missing_evidence_count` (`>= 0`), `explanation_summary` (non-blank), `assessed_at`.
   - `7` short-named `ck_*` checks and `2` indexes (`ix_ioc_risk_assess_org_ioc_at`, `ix_ioc_risk_assess_org_band`).

## Backend (`backend/app/modules/risk_assessment/`)
- **`engine.py` (`ASSESSMENT_VERSION = "m23.1"`):**
  - Combines M19/M21 sightings & warnings (`high_entropy_label`, `dynamic_dns`, `idn_punycode`, `non_standard_port`, `plaintext_http_url`, context-only `non_routable_ip`/`placeholder_hash`), explicit analyst `benign`/`false_positive` status, M12/M16 `intelligence_items.extracted_iocs`, M13 `certin_advisories`, M22 `ioc_enrichment_records` (`rdap` `<30d` domain warning, staleness flags, unavailable records increment `missing_evidence_count`), and recorded `ioc_reputation_results` (freshness-weighted).
  - **Non-negotiable invariants:** zero directional evidence → `risk_band='unknown'`, `risk_score=None`, `data_completeness='insufficient'`, `confidence <= 25`; automated `confidence` hard-capped at `<= 90`; missing/unavailable data NEVER lowers risk or implies benignity.
- **API (`/api/v1/risk-assessment`):**
  - `POST /iocs/{ioc_id}/reputation` (M09 static SSRF guard `resolve_dns=False` on `source_reference_url`, `extra="forbid"`, CSRF + `CASES_MANAGE`, audit `risk.reputation_recorded`).
  - `POST /iocs/{ioc_id}/evaluate` (`extra="forbid"`, CSRF + `CASES_MANAGE`, audit `risk.assessment_evaluated`).
  - `GET /iocs/{ioc_id}` (`INTEL_READ`) and `GET /summary` (`INTEL_READ`).
- **Dashboard (`GET /api/v1/dashboard/summary`):** Adds `high_risk_iocs` and `unknown_risk_iocs`.

## Frontend (`frontend/src/features/risk-assessment/RiskAssessmentView.tsx`)
- Protected route `#/risk-assessment` plus `Assess Risk` shortcuts in `IocManagerView.tsx` and `EnrichmentView.tsx` (`#/risk-assessment?ioc=<id>`).
- Displays org distribution cards, IOC selector, viewer-hidden evaluate & record-reputation controls, explainable Evidence Signals list, Data Limitations & Missing Evidence banner, and Reputation History (safe `rel="noopener noreferrer"` link only for `source_reference_url`; zero clickable IOC links, zero `innerHTML`, zero tokens in `localStorage`).
