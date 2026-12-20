# P4 — Intelligence Topic Recommender Architecture

- **Scope:** Cross-cutting capability mapped across M06, M15, M24–M27, M30, and M36 (no new M-ID)
- **Branch:** `feat/p4-topic-recommender` (stacked on `feat/p3-threat-hunting-room` @ `9de5350`)
- **Migration:** `20261219_0026_topic_recommendations.py` (`TABLE_COUNT: 43 -> 45`)
- **Dependencies added:** Zero new Python or npm dependencies (deterministic offline rule engine `ENGINE_VERSION = "p4.1"`)

## Database Schema (Strictly Org-Private `FORCE RLS`)
- **`user_settings` (M10 additive):** `preferred_sectors` (JSONB list, max 20 slugs), `preferred_regions` (JSONB list, max 20 slugs) — exposed via `GET/PATCH /api/v1/settings/me` (`extra="forbid"`, CSRF + audit).
- **`topic_recommendations`:** Unique `(organization_id, dedup_key)` (`uq_topic_recs_org_dedup`), all 12 v1.2 categories, `relevance_score` (`0..100`), `confidence` (`0..90`), `epistemic_label` (default `'hypothesis'`), `data_freshness`, `date_range_start`/`end`, `sectors`, `regions`, `trigger_entities`, `suggested_questions`, `recommended_pivots`, `recommended_template_key` (verified P2 `templates.py` key), `limitations`, `signal_breakdown`.
- **`topic_recommendation_decisions`:** Unique `(organization_id, recommendation_id)` (`uq_topic_rec_decisions_org_rec`) for org-shared triage (`accepted|dismissed|bookmarked|converted_to_hunt|converted_to_report`) with nullable FKs to `hunt_cases`, `threat_reports`, and `intelligence_bookmarks`.

## Backend Module (`backend/app/modules/recommendations/`)
- `engine.py` — Pure deterministic offline evaluator across M12–M27 and M30 `hunt_cases` (zero live internet or AI calls). Scores by source reliability (A–F), freshness, severity, India/sector/user-interest match, and evidence gaps with novelty penalty; emits cards ONLY when real DB trigger rows exist; keeps indicators defanged.
- `service.py` — Idempotent upsert by `dedup_key` preserving existing analyst decisions; bookmark reuse (`create_bookmark`, ignoring `404`/`409`); real end-to-end `convert_to_hunt` (`hunting/service.py`) and `convert_to_report` (`reports/service.py`).
- `router.py` — Mounted at `/api/v1/recommendations` (`POST /generate`, `GET`, `GET /{id}`, `POST /{id}/decision`, `POST /{id}/convert-to-hunt`, `POST /{id}/convert-to-report`). RBAC: `INTEL_READ` for reads, `CASES_MANAGE` + CSRF for mutations (`viewer` `403`). Redacted audit events: `recommendation.generated`, `recommendation.decided`, `recommendation.converted_to_hunt`, `recommendation.converted_to_report`.
- **Dashboard integration:** `open_recommendations` and `converted_recommendations` KPIs added to `GET /api/v1/dashboard/summary`.

## Frontend
- **`TopicRecommenderView.tsx`** (`#/recommendations`, `p4-recommender` lazy chunk `14.83 kB` / `4.07 kB` gzip): full 12-category filter bar, active-interests strip, KPIs, expandable scoring breakdown, non-clickable defanged IOC triggers, limitations callout, Accept/Dismiss/Bookmark/Start Hunt/Draft Report actions (viewer read-only), honest empty state.
- **Cross-view hooks:** `DashboardView` Top Recommended Topics strip + KPIs; `SearchView` `"Explore Topic Recommendations"` shortcut; `SettingsView` Analyst Intelligence Interests editor w/ quick-toggle chips.
