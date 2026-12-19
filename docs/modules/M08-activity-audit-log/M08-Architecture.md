# THREATNEX M08 — Activity Audit Log Architecture

| Field | Value |
| :--- | :--- |
| **Module** | **M08 — Activity Audit Log** |
| **Branch** | `feat/m08-m05-audit-and-shell` (from `feat/m04-rbac-rls` @ `5fe3199`) |
| **Dependencies** | M02, M03, M04 (`audit_logs` table + RLS created in `20261219_0003`) |

---

## 1. Read-Only API (`GET /api/v1/audit`)
- **RBAC:** Protected by `Permission.AUDIT_READ` (`admin` role only; `analyst` and `viewer` receive `403`).
- **Immutability:** Read-only router — no `POST`, `PUT`, `PATCH`, or `DELETE` routes (`405 Method Not Allowed`).
- **Filters:** `action`, `actor_user_id`, `target_type`, `target_id`, `date_from`, `date_to` (inverted range rejected with `400 INVALID_DATE_RANGE`).
- **Pagination:** Bounded `limit` (`1..100`, default `25`) and `offset >= 0`, deterministic sort `created_at DESC, id DESC`, returns `has_more` and `total`.
- **Defense-in-Depth Secret Redaction:** Re-runs `app.core.logging.redact_sensitive()` on every returned `details` dict before serialization.
- **Tenant Isolation:** Sets transaction-local RLS context (`set_tenant_context`) **and** explicit `WHERE organization_id = ...`.

## 2. Frontend (`frontend/src/features/audit/AuditLogView.tsx`)
- Filter form (`Action`, `Actor User ID`, `Target Type`, `Target ID`, `From`/`To`), Apply/Reset, `Previous`/`Next` pagination.
- Renders redacted JSON via React text node inside `<code>` (**zero `innerHTML`**).
- Honest empty, loading, error, unauthenticated, and non-admin (`403`) states.

## 3. Critical Operational Security Note
- Live Neon `m02-test` inspection confirmed `neondb_owner` has **`rolbypassrls=True`**. Production/runtime traffic and live multi-org RLS assertions **must** use a dedicated **`NOBYPASSRLS`** least-privilege database role so PostgreSQL enforces `audit_logs_tenant_isolation`.
