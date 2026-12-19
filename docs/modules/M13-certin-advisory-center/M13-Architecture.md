# M13 — CERT-In Advisory Center Architecture

## Overview
M13 implements the **CERT-In Advisory Center** per `THREATNEX_Complete_Product_Roadmap_v1.0.docx` (note: normalization/metadata processing is **M16 — Content Processing Engine**). It structures CERT-In advisories with normalized `CIVN`/`CIAD`/`CIAR` IDs, CVE extraction, severity classification, affected software, triage status, and verifiable `source_claim` references.

## Database & Migration (`backend/alembic/versions/20261219_0008_certin_advisories.py`)
- Table: `certin_advisories` (revises `20261219_0007`).
- Hybrid multi-tenancy: nullable `organization_id` (`NULL` = shared platform advisory; non-null = org-private).
- Provenance FKs: `source_id` (`ON DELETE SET NULL`), `intelligence_item_id` (`ON DELETE SET NULL`), `created_by_user_id` (`ON DELETE SET NULL`).
- Fields: `advisory_id`, `advisory_type` (`vulnerability_note|security_advisory|alert|guideline`), `severity` (`critical|high|medium|low|info|unknown`), `title`, plain-text `summary`, `affected_software` (JSONB), `cve_ids` (JSONB), `original_url`, `published_at` (nullable — never fabricated), `collected_at`, `epistemic_label` (default `'source_claim'`), `triage_status` (`new|reviewing|actionable|mitigated|archived`).
- Constraints: `7` exact `ck_certin_advisories_*` check constraints.
- Partial unique indexes:
  - `uq_certin_advisories_shared_id` on `(upper(advisory_id)) WHERE organization_id IS NULL`
  - `uq_certin_advisories_org_id` on `(organization_id, upper(advisory_id)) WHERE organization_id IS NOT NULL`
- Hybrid RLS (`ENABLE` + `FORCE ROW LEVEL SECURITY`): `4` policies (`read`, `insert`, `update`, `delete`) matching `intelligence_sources` (read shared + own org; write own org or `admin` for shared via `app.current_user_role`).

## Backend (`backend/app/modules/certin/`)
- `parser.py`: pure deterministic extractor for `CIVN`/`CIAD`/`CIAR` IDs (zero-padded to 4+ digits, e.g. `civn 2026 12` → `CIVN-2026-0012`), deduplicated uppercase `CVE-YYYY-NNNN+` IDs, severity, advisory type, and affected software. Zero fabrication of missing `published_at`.
- `router.py` (`/api/v1/certin/advisories`):
  - `GET /` (filters: `severity`, `advisory_type`, `triage_status`, `cve_id`, `search`, `date_from`, `date_to`, bounded pagination + `severity_counts`)
  - `GET /{id}` (single advisory with provenance)
  - `POST /` (manual/structured creation; M09 SSRF check `resolve_dns=False`; `extra="forbid"`; CSRF + RBAC; `admin` only for shared)
  - `PATCH /{id}` (update `triage_status`, `severity`, `affected_software`, `summary`; CSRF + RBAC)
  - `POST /sync-from-items` (offline-safe, idempotent extraction from M12 `intelligence_items`; zero live internet calls)
  - Redacted audit events: `certin.advisory_created`, `certin.advisory_updated`, `certin.sync_completed`.
- Dashboard (`GET /api/v1/dashboard/summary`): added `total_certin_advisories` and `critical_high_certin_advisories`.

## Frontend (`frontend/src/features/certin/CertInView.tsx`)
- Wired at protected route `#/certin` in `frontend/src/app/App.tsx`.
- Severity summary cards, filters, CVE/software tags, safe `http(s)` external links (`target="_blank" rel="noopener noreferrer"`), honest `Published: Not provided` fallback, `Sync from Ingested Feeds` button, `Add CERT-In Advisory` form, inline triage selector (hidden/read-only for viewers), zero `innerHTML`, zero tokens in `localStorage`.
- `DashboardView.tsx` surfaces `CERT-In Advisories` and `CERT-In Crit/High`.
