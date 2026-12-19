# M06 — Analyst Dashboard Architecture

## Overview
Provides a real, organization-scoped summary dashboard (`GET /api/v1/dashboard/summary` + `DashboardView.tsx`) powered by live PostgreSQL counts, recent redacted audit logs, and database/schema health metadata. Zero simulated demo data is returned.

## Backend (`backend/app/modules/dashboard/`)
- **Endpoint:** `GET /api/v1/dashboard/summary`
- **Auth & Tenant Scoping:** Requires authenticated session (`get_current_session`). Sets transaction-local tenant context (`set_tenant_context(db, org_id, actor_user_id=actor.id)`). If `actor.organization_id` is `None`, returns zeroed KPIs with `audit_restricted: true` and empty `recent_audit_events`.
- **KPIs:** `total_users`, `active_users`, `active_sessions` (non-revoked, unexpired), and `audit_events_last_7d` (admin only; `0` otherwise).
- **RBAC:** Checks `Permission.AUDIT_READ`. Non-admins receive `audit_restricted: true` and `recent_audit_events: []`. Admins receive up to `5` most recent org-scoped `AuditLog` entries with read-time `redact_sensitive()` applied to `details`.
- **System Summary:** Calls `db_manager.check_connection()` and `_inspect_migrations()` (`version`, `database_status`, `database_latency_ms`, `schema_head`, `total_migrations`).

## Frontend (`frontend/src/features/dashboard/DashboardView.tsx`)
- Wired into the M05 app shell as protected route `#/dashboard`.
- Displays KPI grid, System & Schema Status card, and Recent Audit Events list using safe React JSX rendering (zero `innerHTML`, zero auth tokens in `localStorage`).
- Covers unauthenticated, loading, empty, restricted-audit, error, and refresh states.

## Security & Operational Notes
- Read-only endpoint; never exposes raw credentials, passwords, or session tokens.
- Live PostgreSQL multi-tenant RLS enforcement requires a `NOBYPASSRLS` runtime DB role (Neon `neondb_owner` has `rolbypassrls=True`).
