# P4 — Intelligence Topic Recommender Change Log

- **Migration:** Added `backend/alembic/versions/20261219_0026_topic_recommendations.py` (`user_settings` + `preferred_sectors`/`preferred_regions`; 2 new `FORCE RLS` tables `topic_recommendations` and `topic_recommendation_decisions`).
- **ORM & Exports:** Extended `UserSettings` and added `TopicRecommendation` and `TopicRecommendationDecision` in `backend/app/db/models.py` and `backend/app/db/__init__.py`.
- **Settings & Dashboard:** Extended `settings/{schemas,router}.py` with normalized `preferred_sectors`/`preferred_regions` (max 20); extended `dashboard/router.py` with `open_recommendations` and `converted_recommendations`.
- **Backend Module:** Added `backend/app/modules/recommendations/{__init__.py, schemas.py, engine.py, service.py, router.py}` mounted at `/api/v1/recommendations`.
- **Frontend UI:** Added `frontend/src/features/recommendations/TopicRecommenderView.tsx`, lazy route `#/recommendations` in `App.tsx`, `p4-recommender` manual chunk in `vite.config.ts`, Top Recommended Topics strip in `DashboardView.tsx`, shortcut in `SearchView.tsx`, and Analyst Intelligence Interests section in `SettingsView.tsx`.
- **Tests & Docs:** Added `backend/tests/test_recommendations.py` and `frontend/tests/TopicRecommenderView.test.tsx`; updated `test_database.py`, `test_system_schema.py`, `test_dashboard_and_settings.py`, `DashboardView.test.tsx`, `docs/modules/P4-topic-recommender/`, and `docs/ROADMAP-STATUS.md`.
