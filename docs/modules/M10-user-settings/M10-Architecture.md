# M10 — User Settings Architecture

## Overview
Adds tenant-isolated, persisted analyst preferences (`GET /api/v1/settings/me`, CSRF-protected `PATCH /api/v1/settings/me`, migration `20261219_0004_user_settings.py`, and `SettingsView.tsx`). Core workflows remain fully usable without AI (`ai_assistant_enabled` defaults to `false`).

## Database & Migration (`backend/alembic/versions/20261219_0004_user_settings.py`)
- Table: `user_settings` (revises `20261219_0003`)
  - Columns: `id` (UUID PK), `user_id` (unique FK → `users.id` ON DELETE CASCADE), `organization_id` (indexed FK → `organizations.id` ON DELETE CASCADE), `theme` (`'dark' | 'light'`), `timezone` (`VARCHAR(64)`, default `'UTC'`), `density` (`'default' | 'compact'`), `auto_defang_iocs` (`true`), `ai_assistant_enabled` (`false`), `created_at`, `updated_at`.
  - Check constraints: `ck_user_settings_theme_valid`, `ck_user_settings_density_valid` (no double prefix).
  - RLS: `ENABLE ROW LEVEL SECURITY`, `FORCE ROW LEVEL SECURITY`, and fail-closed `user_settings_tenant_isolation` policy (`FOR ALL` checking `organization_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid`).
- Offline SQL verified cleanly for both `upgrade 20261219_0003:20261219_0004` and `downgrade 20261219_0004:20261219_0003`.

## Backend (`backend/app/modules/settings/`)
- `GET /api/v1/settings/me`: returns persisted row or default `UserSettingsResponse` when absent. Requires authenticated session and `organization_id` (`403` otherwise).
- `PATCH /api/v1/settings/me`: guarded by `require_csrf`, Pydantic `extra="forbid"`, Literal validation for `theme`/`density`, and stdlib `zoneinfo.available_timezones()` validation for `timezone` (max `64` chars). Upserts row and records a redacted `settings.updated` audit event when values change.

## Frontend (`frontend/src/features/settings/SettingsView.tsx`)
- Wired into the M05 shell as protected route `#/settings`.
- Supports theme, density (`data-density="compact"` CSS support in `base.css`), IANA timezone datalist input, IOC auto-defang toggle, and opt-in AI assistant toggle (off by default).
- Sends `X-CSRF-Token` on `PATCH /api/v1/settings/me` and invokes `onPreferencesApplied` to update live shell theme/density immediately.
- Zero auth tokens or secrets stored in `localStorage`.
