# THREATNEX — M17 Deduplication & Correlation Architecture

## Overview
M17 implements a transparent, deterministic, offline-safe **Deduplication & Correlation Engine** (`DETECTOR_VERSION = "m17.1"`) that detects exact duplicates, near duplicates, shared IOCs, shared CVEs, and shared MITRE ATT&CK techniques **without** deleting or overwriting original `intelligence_items` provenance.

- **Branch:** `feat/m17-deduplication-correlation` (stacked on `feat/m16-content-processing` @ `f40128d`)
- **Migration:** `20261219_0012_dedup_and_correlation.py` (`down_revision = "20261219_0011"`)
- **Budget / Stack:** ₹0, Modular Monolith, pure Python stdlib + SQLAlchemy 2.x + PostgreSQL (zero Docker, Elasticsearch, Redis, Kafka, Neo4j, or external AI APIs).

## Database Schema (`20261219_0012`)

### `intelligence_correlations` Table
Stores canonicalized pair links (`left_item_id < right_item_id`) with transparent evidence and analyst review state:
- `organization_id`: `NULL` only when **both** linked items are shared global intel; org UUID when either item is org-private. Two distinct organizations are **never** cross-linked.
- `relation_type`: `exact_duplicate`, `near_duplicate`, `shared_ioc`, `shared_cve`, or `shared_mitre`.
- `similarity_score`: `FLOAT` checked in `[0.0, 1.0]`.
- `match_reasons`: `JSONB` dict recording `fingerprint_match`, `content_hash_match`, `title_jaccard`, `content_jaccard`, `shared_cves`, `shared_iocs`, and `shared_mitre`.
- `review_status`: `auto_detected` (default), `confirmed`, or `dismissed`.
- `epistemic_label`: `hypothesis` (default), upgraded to `analyst_assessment` when confirmed.
- `detector_version`: `'m17.1'`.
- Partial unique indexes: `uq_intel_corr_shared_pair` (`WHERE organization_id IS NULL`) and `uq_intel_corr_org_pair` (`WHERE organization_id IS NOT NULL`).
- Indexes: `left_item_id`, `right_item_id`, `relation_type`, `review_status`, `organization_id`.
- `ENABLE` + `FORCE ROW LEVEL SECURITY` with 4 hybrid policies (`_read`, `_insert`, `_update`, `_delete`).

### `correlation_runs` Table
Records run telemetry (`scope`, `status`, `items_compared`, `links_created`, `links_updated`, `exact_duplicates_found`, `duration_ms`, redacted `error_message`) with `ENABLE` + `FORCE ROW LEVEL SECURITY` and 4 hybrid policies.

## Backend (`backend/app/modules/correlation/`)
- `detector.py`: Bucketed candidate indexing by `normalized_fingerprint`, `content_hash`, `cve_ids`, tagged `extracted_iocs`, `mitre_techniques`, and rare title tokens (buckets capped to avoid noisy words on larger datasets).
  - Precedence: `exact_duplicate` (`1.0`) > `near_duplicate` (content Jaccard `>= 0.65`) > `shared_ioc` > `shared_cve` > `shared_mitre` (`>= 2` shared techniques, or `>= 1` with title Jaccard `>= 0.25`).
- `service.py`: `run_correlation_job` executes idempotent upsert-style refreshes preserving analyst `confirmed`/`dismissed` review state and `epistemic_label`. Emits `correlation.run_completed` audit event.
- `router.py` (`/api/v1/correlations`):
  - `POST /run` (`scope`: `'org'|'all'`, `max_items` `1..500`, `extra="forbid"`, CSRF + `CASES_MANAGE`; `analyst` restricted to `'org'`, `admin` allowed `'all'`).
  - `GET /` (filters: `relation_type`, `review_status`, `min_score`, `item_id`, bounded pagination, summary counts, both items' provenance summaries).
  - `GET /items/{item_id}` (all links for one intelligence item).
  - `PATCH /{id}/review` (`confirmed`/`dismissed`, upgrades `epistemic_label` to `analyst_assessment` on confirm, CSRF + RBAC + `admin`-only for shared links, `correlation.reviewed` audit event).
  - `GET /runs` (recent run telemetry).
- **Dashboard Integration:** Added `total_correlations` and `duplicate_links` KPIs to `GET /api/v1/dashboard/summary`.

## Frontend (`frontend/src/features/correlation/CorrelationView.tsx`)
- Protected route `#/correlations` inside M05 shell.
- Summary KPI cards (`Total Links`, `Duplicates`, `Shared IOC / CVE`, `Confirmed`, `Dismissed`) and filters (`relation_type`, `review_status`, `min_score`).
- Side-by-side provenance cards with safe `http(s)` links (`rel="noopener noreferrer"`), similarity %, `epistemic_label` badges, and explainable `match_reasons` chips (**shared IOCs strictly defanged plain text — never clickable**).
- Run & Confirm/Dismiss controls hidden for viewers (and shared-link reviews restricted to admins). Zero `innerHTML`, zero tokens in `localStorage`.
