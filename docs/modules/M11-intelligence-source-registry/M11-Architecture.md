# M11 — Intelligence Source Registry Architecture

## Overview
M11 launches **Phase 2 (Threat Intelligence Ingestion & Knowledge Graph)** by establishing a hybrid shared/org-private registry of free, public CTI sources. **Zero live outbound HTTP or DNS fetches occur in M11** — all newly registered and preset sources remain honestly marked `never_fetched` until M12.

## Database & Migration (`backend/alembic/versions/20261219_0006_intelligence_sources.py`)
- Table: `intelligence_sources` (revises `20261219_0005`).
- Scope: nullable `organization_id` (`NULL` = shared platform source; non-null = org-private source).
- Columns: `id`, `organization_id`, `name`, `url`, `source_type` (`rss|atom|json_api|advisory_feed|manual`), `category` (`cert_advisory|news|vulnerability|threat_research|ioc_feed`), `region`, `is_enabled`, `poll_interval_minutes` (`15..10080`), `reliability_tier` (`A_completely_reliable`..`F_cannot_be_judged`), `reliability_notes`, `last_fetched_at`, `last_status` (`never_fetched|ok|error|rate_limited`), `last_error`, `created_by_user_id`, `created_at`, `updated_at`.
- Constraints: `7` exact `ck_intelligence_sources_*` check constraints.
- Partial unique indexes:
  - `uq_intelligence_sources_shared_url` on `(lower(url)) WHERE organization_id IS NULL`
  - `uq_intelligence_sources_org_url` on `(organization_id, lower(url)) WHERE organization_id IS NOT NULL`
- RLS (`ENABLE` + `FORCE ROW LEVEL SECURITY`):
  - `intelligence_sources_read` (`FOR SELECT`): shared (`organization_id IS NULL`) or own org.
  - `intelligence_sources_insert` / `update` / `delete`: own org OR (`organization_id IS NULL AND current_setting('app.current_user_role', true) = 'admin'`).
  - `backend/app/db/rls.py` extended with `ACTOR_ROLE_GUC = "app.current_user_role"` and optional `actor_role` parameter on `set_tenant_context()`.

## Backend (`backend/app/modules/sources/`)
- `GET /api/v1/sources`: `INTEL_READ`; filters `category`, `source_type`, `region`, `last_status`, `is_enabled`, bounded pagination (`1–100`).
- `POST /api/v1/sources`: `CASES_MANAGE` + CSRF; `scope="shared"` restricted to `admin` (`403` otherwise); `extra="forbid"`; emits `source.created`.
- `PATCH /api/v1/sources/{id}`: `CASES_MANAGE` + CSRF; shared rows admin-only (`403`); emits `source.toggled` when only `is_enabled` changes, otherwise `source.updated`.
- `DELETE /api/v1/sources/{id}`: `CASES_MANAGE` + CSRF; shared rows admin-only (`403`); emits `source.deleted`.
- `POST /api/v1/sources/presets/seed`: admin-only (`USERS_MANAGE` + CSRF); idempotently inserts curated ₹0 public sources (`CERT-In`, `CISA`, `NVD`, `BleepingComputer`, `The Hacker News`, `Security Affairs`) strictly as `never_fetched`.
- **SSRF Validation (`app/modules/security/ssrf.py`):** Added opt-in `resolve_dns: bool = True` to `validate_outbound_url()`. M11 passes `resolve_dns=False`, blocking disallowed schemes (`file://`, `ftp://`, `gopher://`), embedded credentials, `localhost`/`.local`/`.internal`, and private/loopback/metadata IP literals (`127.0.0.1`, `169.254.169.254`, `::1`, etc.) with **zero network/DNS calls**. M12 will invoke default `resolve_dns=True` immediately before fetching.
- **Dashboard (`GET /api/v1/dashboard/summary`):** Added `total_sources` and `enabled_sources`.

## Frontend (`frontend/src/features/sources/SourcesView.tsx`)
- Wired as protected route `#/sources` in `frontend/src/app/App.tsx`.
- Category/type/region/status filters, Admiralty tier badges (`Tier A`–`Tier F`), create/edit/toggle/delete forms with SSRF error display, admin-only `Seed Public Presets` button, viewer read-only mode, honest `Never fetched` label, zero `innerHTML`, zero tokens in `localStorage`.
- `DashboardView.tsx` surfaces `Total Sources` and `Enabled Sources`.
