# THREATNEX M04 — User & Role Management + RLS Architecture

| Field | Value |
| :--- | :--- |
| **Module** | **M04 — User & Role Management + Fail-Closed PostgreSQL RLS** |
| **Branch** | `feat/m04-rbac-rls` (from `feat/m03-authentication` @ `5a8afdf`) |
| **Migration** | `20261219_0003_rbac_and_rls.py` (`down_revision = 20261219_0002`) |

---

## 1. RBAC Matrix (`backend/app/modules/users/rbac.py`)
Fail-closed: unknown, empty, or missing roles grant **zero** permissions.

| Role | `users:read` | `users:manage` | `audit:read` | `intel:read` | `cases:manage` |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `admin` | YES | YES | YES | YES | YES |
| `analyst` | YES | NO | NO | YES | YES |
| `viewer` | NO | NO | NO | YES | NO |

## 2. Fail-Closed PostgreSQL RLS (`backend/app/db/rls.py` + `20261219_0003`)
- Tables protected with `ENABLE ROW LEVEL SECURITY` **and** `FORCE ROW LEVEL SECURITY`:
  - `users`
  - `user_sessions`
  - `audit_logs`
- **Tenant isolation policy (`FOR ALL`):**
  `organization_id IS NOT NULL AND organization_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid`
  *(Zero missing-context bypass: unset/empty `app.current_org_id` yields `0` rows.)*
- **Narrow read-only auth lookup policies (`FOR SELECT` only):**
  - `users_select_auth_lookup` and `user_sessions_select_auth_lookup` allow pre-tenant login/session resolution **only** when `app.auth_lookup_mode = '1'`. Cannot `INSERT`, `UPDATE`, or `DELETE`.
- **Transaction-local GUCs:** `set_config(..., true)` validated via `UUID(...)` in `app/db/rls.py` so malformed tenant IDs fail immediately.

## 3. Last-Admin Protection & Instant Session Revocation (`service.py`)
- Before demoting or deactivating any member, `_lock_active_admin_ids()` locks active admin rows deterministically via `ORDER BY id FOR UPDATE`.
- If the target is the sole active admin in the organization → HTTP **`409 LAST_ADMIN_PROTECTED`**.
- Any role downgrade or deactivation **immediately revokes every active `user_sessions` row** for that user inside the same transaction.
- Every invite/role-change/status-change appends a **secret-redacted** `audit_logs` event (`record_audit_event()` reusing `app.core.logging.redact_sensitive()`).

## 4. API Endpoints (`/api/v1/users`)
- `GET /api/v1/users` (`users:read`)
- `POST /api/v1/users` (`users:manage` + CSRF)
- `PATCH /api/v1/users/{user_id}/role` (`users:manage` + CSRF)
- `PATCH /api/v1/users/{user_id}/status` (`users:manage` + CSRF)

## 5. Frontend (`UsersManagementView.tsx`)
- Wired into `App.tsx` via `AuthPanel`'s `onAuthChange` callback (no tokens or passwords in `localStorage`).
- Explicit accessible confirmation dialog (`role="dialog"`, `aria-modal="true"`) before any role or activation change — zero `innerHTML`, zero `window.confirm()`.
