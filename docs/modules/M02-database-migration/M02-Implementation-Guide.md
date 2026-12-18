# THREATNEX M02 — Implementation Guide

## 1. Incremental Preservation of M01
- All M01 files under `docs/modules/M01-project-foundation/` remain intact.
- Pure ASGI `RequestContextMiddleware` (`app/core/middleware.py`) and normalized error handlers (`app/core/errors.py`) remain intact.
- `GET /api/v1/health/live` remains completely independent of PostgreSQL.

## 2. Key Implementation Patterns
1. **Fail-Closed Database URL Validation (`app/core/config.py`):**
   - Empty `DATABASE_URL` is treated cleanly as unconfigured (`database_configured == False`).
   - Any non-empty `DATABASE_URL` must use `postgresql+psycopg://`, include a host and database name, and pass port validation—without ever echoing passwords in exceptions.
2. **Lazy Engine Init & Threadpool Health Probe (`app/core/database.py`, `app/api/v1/health.py`):**
   - `create_engine` does not force a TCP socket during app import, so FastAPI starts cleanly and serves `/health/live` even if PostgreSQL restarts.
   - `/health/ready` runs `db_manager.check_connection()` via `fastapi.concurrency.run_in_threadpool` so synchronous `psycopg` 3 I/O never blocks the async event loop.
   - Returns HTTP `503` + `status: "not_ready"` when a configured DB cannot be reached.
3. **Request-Scoped Sessions (`app/db/session.py`):**
   - Route handlers in M03+ inject `session: Session = Depends(get_db_session)`.
   - `session_scope()` automatically rolls back on unhandled exceptions and always closes the session back to the pool in `finally`.
4. **Frontend Status Accuracy (`frontend/src/features/system-status/SystemStatusPanel.tsx`):**
   - Uses `fetchApiResponse()` to inspect both HTTP `200` and HTTP `503` JSON payloads from `/api/v1/health/ready`, accurately separating `Connected`, `Database Not Configured`, `Database Unavailable`, `Degraded`, and `Backend Unreachable`.
