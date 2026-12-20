# M38 & M39 — AI Research Assistant & Local AI: Change Log

## `2026-12-19` — Initial M38–M39 Implementation (`feat/m38-m39-ai-assistant-local-ai`)

- **Database / Alembic:** Added `backend/alembic/versions/20261219_0030_ai_assistant_local_ai.py` (`TABLE_COUNT: 51 -> 53`) creating strictly org-private RLS tables `ai_provider_configs` and `ai_assistant_runs`.
- **ORM Models & Exports:** Added `AIProviderConfig` and `AIAssistantRun` to `backend/app/db/models.py` and exported them in `backend/app/db/__init__.py`.
- **Backend Module (`backend/app/modules/ai_assistant/`):** Added `schemas.py`, `providers.py`, `grounding.py`, `service.py`, and `router.py` (mounted at `/api/v1/ai-assistant` in `backend/app/api/v1/router.py`).
- **Dashboard Hook:** Added `ai_drafts_pending_review` and `local_ai_status` to `backend/app/modules/dashboard/router.py` and `frontend/src/features/dashboard/DashboardView.tsx`.
- **Frontend UI & Build:** Added `frontend/src/features/ai-assistant/AiAssistantView.tsx`, lazy route `#/ai-assistant` in `frontend/src/app/App.tsx`, and `p6-ai` chunk in `frontend/vite.config.ts` (`16.57 kB`).
- **Tests:** Added `backend/tests/test_ai_assistant.py` and `frontend/tests/AiAssistantView.test.tsx`; updated `test_database.py`, `test_system_schema.py`, `test_dashboard_and_settings.py`, and `DashboardView.test.tsx` for head `20261219_0030` (`30` revisions, `53` tables).
