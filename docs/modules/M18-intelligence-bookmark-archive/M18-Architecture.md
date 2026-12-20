# THREATNEX — M18 Intelligence Bookmark & Archive Architecture

## Overview
M18 completes **Phase 2 (Intelligence Collection & Research, M11–M18)** by adding an org-private **Intelligence Bookmark & Archive** workflow that saves immutable provenance snapshots of `intelligence_items` and `certin_advisories` alongside analyst curation fields (TLP classification, tags, folders, priority, annotations, epistemic label, and archive lifecycle).

- **Branch:** `feat/m18-bookmark-archive` (stacked on `feat/m17-deduplication-correlation` @ `7ae542a`)
- **Migration:** `20261219_0013_intelligence_bookmarks.py` (`down_revision = "20261219_0012"`)
- **Budget / Stack:** ₹0, Modular Monolith, FastAPI + SQLAlchemy 2.x + PostgreSQL + React/TS/Vite (zero Docker, Elasticsearch, Redis, Kafka, Neo4j, or external AI APIs).

## Database Schema (`20261219_0013`)

### `intelligence_bookmarks` Table (Strictly Org-Private)
- `organization_id` (non-null FK → `organizations.id` ON DELETE CASCADE), `created_by_user_id` (nullable FK → `users.id` ON DELETE SET NULL).
- `record_type` (`intel_item` | `certin_advisory`), nullable FKs `intel_item_id` and `certin_advisory_id` (both `ON DELETE SET NULL` so deleting/pruning an upstream source item never destroys an analyst's bookmarked evidence snapshot!).
- **Immutable provenance snapshots:** `title_snapshot`, `source_name_snapshot`, `original_url_snapshot`, `published_at_snapshot` (nullable — never fabricated), `collected_at_snapshot`.
- **Curation & archive fields:** `tags` (JSONB list, max 20 normalized lowercase tags), `classification` (`tlp_clear` | `tlp_green` | `tlp_amber` | `tlp_amber_strict` | `tlp_red` | `unclassified`), `priority` (`low` | `medium` | `high` | `critical`), `folder` (non-blank, lowercase), `annotation`, `epistemic_label` (default `analyst_assessment`), `is_archived`, `archived_at`.
- **Constraints:** `9` short-named `ck_*` constraints including `target_type_integrity`.
- **Indexes:** partial unique `uq_intel_bookmarks_org_item` (`WHERE intel_item_id IS NOT NULL`), `uq_intel_bookmarks_org_certin` (`WHERE certin_advisory_id IS NOT NULL`), plus `(organization_id, is_archived, created_at)`, `(classification)`, `(priority)`, and `(folder)`.
- **RLS:** `ENABLE` + `FORCE ROW LEVEL SECURITY` with fail-closed `intelligence_bookmarks_tenant_isolation` (`FOR ALL`).

## Backend (`backend/app/modules/bookmarks/`)
- `schemas.py`: `normalize_tags` (lowercase, trim, deduplicate, max `20`, max `40` chars each), strict `extra="forbid"` request schemas (preventing snapshot spoofing on `PATCH`).
- `service.py`: `create_bookmark` verifies hybrid-RLS visibility, copies provenance snapshots verbatim, rejects duplicates with `409 Conflict`, emits `bookmark.created`. `update_bookmark` updates curation/archive fields without ever mutating provenance snapshots, auto-sets/clears `archived_at`, and emits `bookmark.updated` / `bookmark.archived` / `bookmark.restored`. `compute_facets` calculates `total_active`, `total_archived`, `by_classification`, `by_folder`, and `top_tags`.
- `router.py` (`/api/v1/bookmarks`): `GET /`, `GET /{id}` (incl. `source_record_present`), `POST /` (`201` / `409`), `PATCH /{id}`, `DELETE /{id}` (`204`, emits `bookmark.deleted`).
- **Dashboard Integration:** Added `total_bookmarks` and `archived_bookmarks` KPIs to `GET /api/v1/dashboard/summary`.

## Frontend
- [BookmarksView.tsx](file:///home/atyanand/Downloads/threatnexf/THREATNEX-Codespaces-Bootstrap-v0.2.2/threatnex/frontend/src/features/bookmarks/BookmarksView.tsx) at protected route `#/bookmarks`: Active / Archived / All tabs, KPI strip, filters (`classification`, `priority`, `folder`, `tag`, search), safe `http(s)` links (`rel="noopener noreferrer"`), honest `source removed (snapshot kept)` badge, and inline Edit / Archive / Restore / Delete controls (hidden for viewers).
- [QuickBookmarkButton.tsx](file:///home/atyanand/Downloads/threatnexf/THREATNEX-Codespaces-Bootstrap-v0.2.2/threatnex/frontend/src/features/bookmarks/QuickBookmarkButton.tsx): reusable CSRF-protected button embedded in `SearchView.tsx`, `GlobalFeedView.tsx`, and `CertInView.tsx` (hidden for viewers; handles `201` → `Bookmarked` and `409` → `Already bookmarked`).
- Zero `innerHTML`, zero auth tokens in `localStorage`.
