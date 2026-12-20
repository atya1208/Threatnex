# THREATNEX M04 — Change Log (`feat/m04-rbac-rls`)

## 2026-12-19 — Initial M04 Implementation (RBAC, Last-Admin Lock, Audit Hook & Fail-Closed RLS)
- **Branch:** Created `feat/m04-rbac-rls` from `feat/m03-authentication` (`5a8afdf`).
- **Migration (`20261219_0003_rbac_and_rls.py`):** Added `users.role` (`admin`/`analyst`/`viewer` check constraint + `ix_users_org_role_active`), `audit_logs` table, `ENABLE`/`FORCE ROW LEVEL SECURITY` on `users`, `user_sessions`, `audit_logs`, fail-closed `*_tenant_isolation` policies, and narrow `FOR SELECT` auth lookup policies.
- **RLS Helper (`backend/app/db/rls.py`):** Parameterized transaction-local `set_config(..., true)` helpers with strict `UUID` validation and context managers (`tenant_context_scope`, `auth_lookup_scope`).
- **Users/RBAC Module (`backend/app/modules/users/`):** Added `rbac.py`, `audit.py`, `schemas.py`, `service.py` (`FOR UPDATE` last-admin protection + instant session revocation), and `router.py` (`/api/v1/users`). Updated `main.py` CORS to allow `PATCH` and `router.py` to mount `users_router`.
- **Auth Integration:** Updated `auth` to assign `role="admin"` on bootstrap, include `role` in `PublicUserResponse`, and apply `auth_lookup_scope` / `set_tenant_context`.
- **Frontend (`frontend/src/features/users/`):** Added `types.ts`, `usersApi.ts`, and `UsersManagementView.tsx` (explicit confirmation dialog, no `innerHTML`, no tokens in `localStorage`); integrated into `App.tsx` via `AuthPanel`'s `onAuthChange` callback.
- **Tests:** Added `backend/tests/test_rbac_rls.py` and `frontend/tests/UsersManagementView.test.tsx`; updated `test_database.py`, `test_system_schema.py`, and `test_auth.py`.
