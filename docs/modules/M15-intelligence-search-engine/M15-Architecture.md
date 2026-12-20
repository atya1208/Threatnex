# M15 — Intelligence Search Engine Architecture

## Overview
M15 delivers unified, 100% parameterized threat intelligence search across **both** `intelligence_items` (M12/M14) and `certin_advisories` (M13) using native PostgreSQL GIN full-text search — **zero Elasticsearch, Docker, Redis, Kafka, or extra PG extensions**.

## Database & Migration (`backend/alembic/versions/20261219_0010_intelligence_search.py`)
- **Native PostgreSQL GIN FTS Expression Indexes:**
  - `ix_intelligence_items_fts` on `intelligence_items` using `to_tsvector('english', coalesce(title, '') || ' ' || coalesce(summary, '') || ' ' || coalesce(source_name_snapshot, ''))`
  - `ix_certin_advisories_fts` on `certin_advisories` using `to_tsvector('english', coalesce(advisory_id, '') || ' ' || coalesce(title, '') || ' ' || coalesce(summary, ''))`
- **`saved_searches` (strictly org-private):**
  - Columns: `id` (UUID PK), `organization_id` (non-null FK → `organizations.id` CASCADE), `owner_user_id` (non-null FK → `users.id` CASCADE), `name` (`VARCHAR(120)`, `ck_saved_searches_name_not_blank`), `query_text` (`VARCHAR(256)`), `filters` (JSONB), `created_at`, `updated_at`.
  - Indexes: `ix_saved_searches_org_created_at`, `ix_saved_searches_owner_user_id`.
  - RLS: `ENABLE` + `FORCE ROW LEVEL SECURITY` with fail-closed `saved_searches_tenant_isolation` policy (`FOR ALL`).

## Backend (`backend/app/modules/search/`)
- **`query.py`:** Safe token extraction (ignoring quotes/SQL metacharacters), deterministic fallback relevance scoring (title weighted `2.0`, body `1.0`), and dialect detection (`is_postgresql_session`).
- **`service.py`:** Parameterized unified search using `websearch_to_tsquery('english', :q)` + `ts_rank_cd` on PostgreSQL (with parameterized `ILIKE` + token-match fallback for unit tests). Filters: `q`, `record_type` (`all|intel_item|certin_advisory`), `source_id`, `region`, `category`, `threat_type`, `severity`, `date_from`, `date_to` (against `coalesce(published_at, collected_at)`), `sort` (`relevance|newest|oldest`), bounded `limit`/`offset`. Computes facets (`by_record_type`, `by_region`, `by_category`, `by_threat_type`, `by_severity`) and preserves full provenance (`published_at=None` if absent, `epistemic_label='source_claim'`).
- **`router.py`:**
  - `GET /api/v1/search` (`INTEL_READ`)
  - `GET /api/v1/search/saved` (`INTEL_READ`, org-private)
  - `POST /api/v1/search/saved` & `DELETE /api/v1/search/saved/{id}` (`CASES_MANAGE` + CSRF; `extra="forbid"`; viewer `403`; redacted audit events `search.saved_created`, `search.saved_deleted`).

## Frontend (`frontend/src/features/search/SearchView.tsx`)
- Wired at protected route `#/search` in `frontend/src/app/App.tsx`.
- Full filter form + Reset Filters button, facet count chips, unified result cards with `Intel Item` / `CERT-In Advisory` badges, safe `http(s)` `rel="noopener noreferrer"` links, honest `Published: Not provided`, `source_claim` badge, CVE chips, and safe React token-split `<mark>` highlighting (**zero `innerHTML` / `dangerouslySetInnerHTML`**).
- Org-private Saved Searches panel (apply preset, save current search, delete — create/delete hidden for viewers). Zero auth tokens in `localStorage`.
