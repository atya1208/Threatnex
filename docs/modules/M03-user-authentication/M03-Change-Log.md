# THREATNEX M03 — Change Log (`feat/m03-authentication`)

## 2026-12-19 — Initial M03 Authentication Implementation (Unpushed — Pending Review)
- **Branch:** Created `feat/m03-authentication` from `feat/m09-security-foundation` (`55ceb2c`).
- **Database & Migration (`20261219_0002_authentication_schema.py`):** Extended `users` (`display_name`, `password_hash`, `failed_login_attempts`, `locked_until`, `last_login_at`, check constraint `failed_login_non_negative`); added `user_sessions` (SHA-256 `token_hash` & `csrf_token_hash`) and singleton `workspace_state` (`id = 1`).
- **Backend (`backend/app/modules/auth/`):** Added `schemas.py`, `repository.py`, `service.py`, `dependencies.py`, `router.py`; mounted `/api/v1/auth` (`/status`, `/bootstrap`, `/login`, `/logout`, `/me`); enabled credentialed CORS with explicit origin allowlist & `X-CSRF-Token`.
- **Frontend (`frontend/src/features/auth/`):** Added `types.ts`, `authApi.ts`, `AuthPanel.tsx` integrated into `App.tsx` + `base.css`. Zero passwords/tokens stored in `localStorage`.
- **Tests:** Added `backend/tests/test_auth.py` & `frontend/tests/AuthPanel.test.tsx`; updated `test_database.py`, `test_system_schema.py`, `SystemStatusPanel.test.tsx`, `SchemaInspectorPanel.test.tsx`.
- **Docs:** Added `M03-Architecture.md`, `M03-Learning-Notes-Hinglish.md`, `M03-Change-Log.md`, `M03-Testing-Report.md`; updated `docs/ROADMAP-STATUS.md`.
