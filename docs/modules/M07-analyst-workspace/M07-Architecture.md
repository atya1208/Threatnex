# M07 — Analyst Workspace Architecture

## Overview
M07 completes **Phase 1 (M01–M10)** by adding org-scoped analyst tasks and epistemic notes protected by RBAC, CSRF, audit logging, and fail-closed PostgreSQL RLS. It also feeds real task/note KPIs directly into the M06 Analyst Dashboard.

## Database & Migration (`backend/alembic/versions/20261219_0005_analyst_workspace.py`)
- **`analyst_tasks`** (revises `20261219_0004`):
  - Columns: `id` (UUID PK), `organization_id` (FK → `organizations.id` CASCADE), `owner_user_id` (FK → `users.id` CASCADE), `title` (`VARCHAR(200)`), `description` (`TEXT`), `status` (`todo | in_progress | blocked | done`), `priority` (`low | medium | high | critical`), `due_at`, `created_at`, `updated_at`.
  - Check constraints: `ck_analyst_tasks_title_not_blank`, `ck_analyst_tasks_status_valid`, `ck_analyst_tasks_priority_valid`.
  - Indexes: `ix_analyst_tasks_organization_id`, `ix_analyst_tasks_owner_user_id`, `ix_analyst_tasks_org_status_priority`.
  - RLS: `ENABLE` + `FORCE ROW LEVEL SECURITY` with `analyst_tasks_tenant_isolation` (`FOR ALL`).
- **`analyst_notes`**:
  - Columns: `id` (UUID PK), `organization_id` (FK → `organizations.id` CASCADE), `author_user_id` (FK → `users.id` CASCADE), `task_id` (nullable FK → `analyst_tasks.id` SET NULL), `title` (`VARCHAR(200)`), `content` (`TEXT`), `epistemic_label` (`observed_fact | source_claim | analyst_assessment | hypothesis`), `created_at`, `updated_at`.
  - Check constraints: `ck_analyst_notes_title_not_blank`, `ck_analyst_notes_content_not_blank`, `ck_analyst_notes_epistemic_label_valid`.
  - Indexes: `ix_analyst_notes_organization_id`, `ix_analyst_notes_author_user_id`, `ix_analyst_notes_task_id`, `ix_analyst_notes_epistemic_label`.
  - RLS: `ENABLE` + `FORCE ROW LEVEL SECURITY` with `analyst_notes_tenant_isolation` (`FOR ALL`).

## Backend (`backend/app/modules/workspace/`)
- **Read endpoints (`Permission.INTEL_READ`):** `GET /api/v1/workspace/tasks`, `GET /api/v1/workspace/notes` (filters: `status`, `priority`, `task_id`, `epistemic_label`; bounded pagination `1–100`).
- **Write endpoints (`Permission.CASES_MANAGE`, `enforce_csrf=True`):**
  - `POST /api/v1/workspace/tasks` (`201`, emits `workspace.task_created`)
  - `PATCH /api/v1/workspace/tasks/{task_id}` (`200`, emits `workspace.task_updated`)
  - `DELETE /api/v1/workspace/tasks/{task_id}` (`204`, emits `workspace.task_deleted`)
  - `POST /api/v1/workspace/notes` (`201`, verifies optional `task_id` belongs to same org, emits `workspace.note_created`)
  - `DELETE /api/v1/workspace/notes/{note_id}` (`204`, emits `workspace.note_deleted`)
- All request models set `ConfigDict(extra="forbid")`, strip/reject blank strings, and call `set_tenant_context(db, org_id, actor_user_id=user.id)`.
- CORS in `backend/app/main.py` updated to allow `DELETE`.
- **Dashboard integration (`backend/app/modules/dashboard/router.py`):** added `open_tasks`, `high_priority_tasks`, and `total_notes` to `GET /api/v1/dashboard/summary`.

## Frontend (`frontend/src/features/workspace/WorkspaceView.tsx`)
- Wired as protected route `#/workspace` in `frontend/src/app/App.tsx`.
- Task create/status/priority filters + delete, epistemic note editor with explicit badges (`Observed Fact`, `Source Claim`, `Analyst Assessment`, `Hypothesis`), read-only mode for `viewer`, CSRF headers on all mutations, loading/empty/error states, zero `innerHTML`, zero auth tokens in `localStorage`.
- `DashboardView.tsx` surfaces `Open Tasks`, `High-Priority Tasks`, and `Analyst Notes`.
