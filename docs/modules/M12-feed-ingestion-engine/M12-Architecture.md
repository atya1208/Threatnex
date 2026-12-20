# M12 — Threat Intelligence Feed Engine Architecture

## Overview
M12 implements safe, SSRF-guarded, idempotent feed ingestion for RSS 2.0, Atom 1.0, CISA KEV JSON, and JSON Feed 1.0/1.1 sources inside the Modular Monolith (zero Docker/Redis/Celery/Kafka/paid APIs).

## Database & Migration (`backend/alembic/versions/20261219_0007_feed_ingestion.py`)
- **`intelligence_items`** (revises `20261219_0006`):
  - Provenance snapshot fields: `source_id` (FK CASCADE), `source_name_snapshot`, `external_id`, `canonical_url`, `title`, plain-text `summary`, `raw_categories` (JSONB), `published_at` (nullable — never fabricated), `collected_at`, 64-char SHA-256 hex `content_hash`, `epistemic_label` (default `'source_claim'`).
  - Unique idempotency constraint: `uq_intelligence_items_source_canonical_url` (`source_id`, `canonical_url`).
  - Indexes: `collected_at`, `published_at`, `source_id`, `organization_id`.
- **`feed_fetch_runs`**:
  - Tracks `status` (`ok|error|rate_limited|ssrf_blocked`), `http_status`, `items_fetched`, `items_created`, `items_skipped`, `duration_ms`, redacted/truncated `error_message`, `started_at`, `finished_at`.
  - Indexes: `(source_id, started_at)`, `organization_id`.
- **Hybrid RLS:** Both tables have `ENABLE` + `FORCE ROW LEVEL SECURITY` with `4` policies matching `intelligence_sources` (read shared + own org; write own org or `admin` for shared).

## Backend (`backend/app/modules/feeds/`)
- **`fetcher.py`:** `httpx.Client` promoted to main `pyproject.toml` dependencies (`httpx==0.29.0` locked in `uv.lock`). Uses `follow_redirects=False`, manual redirect loop (max `3` hops), M09 `validate_outbound_url(..., resolve_dns=True)` on initial URL AND `validate_redirect_target(..., resolve_dns=True)` on every hop, `10.0s` timeout, `2 MiB` streaming byte cap, and `User-Agent: THREATNEX/0.2`. Maps HTTP `429` explicitly to `rate_limited`.
- **`parsers.py`:** Rejects `<!DOCTYPE` and `<!ENTITY` declarations (case-insensitive) prior to `xml.etree.ElementTree` parsing to block XXE/billion-laughs; parses RSS 2.0, Atom 1.0, CISA KEV JSON, and JSON Feed; strips HTML safely to plain text via stdlib `html.parser` (dropping `<script>`/`<style>` blocks); computes SHA-256 `content_hash`; leaves `published_at` as `None` when absent.
- **`service.py`:** Updates `intelligence_sources.last_fetched_at`, `last_status`, and redacted `last_error` after every fetch run (`ssrf_blocked` maps to `error` on the source row while preserved as `ssrf_blocked` in `feed_fetch_runs`), deduplicates by `(source_id, canonical_url)`, and emits redacted audit events (`feed.fetch_completed`, `feed.fetch_failed`).
- **`router.py`:**
  - `GET /api/v1/feeds/items` & `GET /api/v1/feeds/runs` (`INTEL_READ`, filters + pagination)
  - `POST /api/v1/feeds/sources/{source_id}/fetch` & `POST /api/v1/feeds/fetch-enabled` (`CASES_MANAGE` + CSRF; `admin` required for shared sources; viewer `403`).
- **Dashboard (`GET /api/v1/dashboard/summary`):** Added `total_intel_items` and `failing_sources`.

## Frontend (`frontend/src/features/feeds/FeedsView.tsx`)
- Wired at protected route `#/feeds` in `frontend/src/app/App.tsx`.
- Validates external `<a href>` schemes to `http:`/`https:` only with `target="_blank" rel="noopener noreferrer"`; renders plain-text summaries, `source_claim` badge, honest `Published: Not provided` fallback, Fetch Runs health table, CSRF-protected fetch buttons (hidden for viewers), zero `innerHTML`, zero tokens in `localStorage`.
- `DashboardView.tsx` surfaces `Intel Items` and `Failing Sources`.
