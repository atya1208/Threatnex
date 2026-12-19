# M14 — Global Intelligence Feed Architecture

## Overview
M14 builds the **Global Intelligence Feed** directly atop the existing `intelligence_items` table (zero duplicate item table) with deterministic offline threat classification, source freshness/staleness monitoring, faceted filtering, provenance snapshots, and triage workflow.

## Database & Migration (`backend/alembic/versions/20261219_0009_global_feed_metadata.py`)
- Extends `intelligence_items` (revises `20261219_0008`) with:
  - `region` (`VARCHAR(64)`, default `'global'`, `ck_intelligence_items_region_not_blank`)
  - `category` (`VARCHAR(32)`, default `'news'`, `ck_intelligence_items_category_valid`)
  - `threat_type` (`VARCHAR(32)`, default `'general'`, `ck_intelligence_items_threat_type_valid`)
  - `severity_hint` (`VARCHAR(16)`, default `'unknown'`, `ck_intelligence_items_severity_hint_valid`)
  - `cve_ids` (`JSONB`, default `'[]'::jsonb`)
  - `triage_status` (`VARCHAR(24)`, default `'new'`, `ck_intelligence_items_triage_status_valid`)
- Indexes added on `region`, `category`, `threat_type`, `severity_hint`, and `triage_status`.
- Existing `ENABLE` + `FORCE ROW LEVEL SECURITY` and `4` hybrid policies on `intelligence_items` are preserved untouched.
- Clean rollback in `downgrade()` back to `20261219_0008` (short constraint names used so `NAMING_CONVENTION` avoids double-prefixing).

## Backend (`backend/app/modules/global_feed/` + M12 & Dashboard)
- **`classifier.py`:** Pure deterministic offline classifier deriving `threat_type`, `severity_hint`, and deduplicated uppercase `cve_ids` (`CVE-YYYY-NNNN+`). Never fabricates missing `published_at`; items remain `epistemic_label='source_claim'`.
- **`freshness.py`:** Classifies sources into `never_fetched`, `rate_limited`, `failing`, `stale` (enabled and `last_fetched_at` older than `2 * poll_interval_minutes`), or `healthy`. Defines international scope (`region != 'india' OR category != 'cert_advisory'`).
- **M12 Integration (`backend/app/modules/feeds/service.py`):** Every newly ingested item automatically inherits `source.region`, `source.category`, and classified `threat_type`/`severity_hint`/`cve_ids`.
- **`router.py` (`/api/v1/global-feed`):**
  - `GET /items`: `scope=international|all`, faceted counts (`categories`, `threat_types`, `severities`, `regions`), freshness summary, `reliability_tier` provenance, filters (`region`, `category`, `threat_type`, `severity_hint`, `triage_status`, `source_id`, `cve_id`, `search`, `date_from`, `date_to`), bounded pagination.
  - `GET /items/{id}`: single item detail with provenance.
  - `PATCH /items/{id}/triage`: CSRF + RBAC (viewer `403`, analyst/admin for own org, admin for shared) + `global_feed.item_triaged` audit event.
  - `POST /classify`: offline-safe idempotent backfill/re-classification + `global_feed.classify_completed` audit event.
  - `POST /fetch`: triggers M12 SSRF-guarded fetch for enabled international sources (CSRF + RBAC).
- **Dashboard (`GET /api/v1/dashboard/summary`):** Added `global_feed_items` and `stale_sources`.

## Frontend (`frontend/src/features/global-feed/GlobalFeedView.tsx`)
- Wired at protected route `#/global-feed` in `frontend/src/app/App.tsx`.
- Freshness & health strip (`Healthy`, `Stale`, `Failing`, `Rate Limited`, `Never Fetched`), faceted filter bar, safe `http(s)` `rel="noopener noreferrer"` links, Admiralty tier label, `source_claim` badge, threat-type & severity badges, CVE chips, honest `Published: Not provided`, `Fetch Global Feeds` / `Re-classify Items` buttons & inline triage selector (hidden/read-only for viewers), zero `innerHTML`, zero tokens in `localStorage`.
- `DashboardView.tsx` surfaces `Global Feed Items` and `Stale Sources`.
