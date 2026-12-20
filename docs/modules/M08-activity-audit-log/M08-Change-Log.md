# THREATNEX M08 — Change Log (`feat/m08-m05-audit-and-shell`)

## 2026-12-19 — Initial M08 Activity Audit Log Implementation
- **Backend (`backend/app/modules/audit/`):** Added `schemas.py`, `service.py` (tenant-scoped, explicit org filter + RLS, date validation, deterministic sort, read-time redaction), and read-only `router.py` (`GET /api/v1/audit`, `Permission.AUDIT_READ`). Mounted in `app/api/v1/router.py`.
- **Frontend (`frontend/src/features/audit/`):** Added `types.ts`, `auditApi.ts`, and `AuditLogView.tsx` (filters, pagination, safe DOM rendering, empty/error/non-admin states).
- **Tests:** Added `backend/tests/test_audit_log.py` and `frontend/tests/AuditLogView.test.tsx`.
- **Security Note:** Documented `NOBYPASSRLS` runtime app-role requirement.
