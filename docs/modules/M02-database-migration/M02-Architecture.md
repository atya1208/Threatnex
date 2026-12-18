# THREATNEX M02 — Database & Migration Architecture

| Field | Value |
| :--- | :--- |
| **Module** | M02 — Database & Migration System (`v0.2.2`) |
| **Architecture Style** | Modular Monolith (incremental build on M01) |
| **Database Stack** | Native Ubuntu PostgreSQL + SQLAlchemy 2.x + Alembic + psycopg 3 |
| **Infrastructure Constraints** | No Docker, Kubernetes, Redis, Elasticsearch, or Kafka; ₹0 budget |

## 1. Layered Design Inside the Modular Monolith

M02 extends the M01 backend cleanly without modifying existing M01 middleware, error envelopes, or routing structure:

- **`app/core/config.py`** — Single Pydantic Settings authority. Adds `DATABASE_URL` (`SecretStr | None`), `DATABASE_POOL_SIZE`, `DATABASE_MAX_OVERFLOW`, `DATABASE_POOL_TIMEOUT`, `DATABASE_POOL_RECYCLE`, and `DATABASE_CONNECT_TIMEOUT`, accepting both standard `DATABASE_*` and `THREATNEX_DATABASE_*` environment variables. Enforces the `postgresql+psycopg://` dialect and never leaks credentials in `repr()` or validation errors.
- **`app/core/database.py`** — `DatabaseManager` owns SQLAlchemy `Engine` creation, `QueuePool` parameters (`pool_pre_ping=True`, `connect_timeout`), `sessionmaker`, live `SELECT 1` readiness probes (`check_connection()`), and clean shutdown disposal (`dispose()`).
- **`app/db/base.py`** — Declarative ORM `Base` with deterministic `NAMING_CONVENTION` and UTC `TimestampMixin`.
- **`app/db/models.py`** — Minimal foundation models (`Organization`, `User`) imported by `app/db/__init__.py` so Alembic automatically inspects complete metadata.
- **`app/db/session.py`** — `session_scope()` context manager (commit-explicit, automatic rollback on exception, guaranteed close) and FastAPI `get_db_session` dependency.
- **`app/main.py`** — Integrates `DatabaseManager` with FastAPI's `lifespan` hook so pooled connections initialize lazily on startup and dispose cleanly on shutdown.
- **`app/api/v1/health.py`** — Preserves `/health/live` as DB-independent (`200 OK` even when PostgreSQL is offline) and upgrades `/health/ready` to execute `db_manager.check_connection()` on a worker thread (`run_in_threadpool`), returning `503 Service Unavailable` (`status: "not_ready"`) whenever a configured database is unreachable.

## 2. Hybrid Multi-Tenancy Foundation & Deferred RLS Plan

THREATNEX is architected as a **Hybrid Multi-Tenant** CTI workbench:
1. **Shared Threat Intelligence (Global Scope):** Public advisories, threat reports, shared IOCs, threat actors, malware families, vulnerabilities, and MITRE ATT&CK data.
2. **Private Organization Data (Tenant-Isolated Scope):** Investigations, analyst notes, uploaded evidence, private reports, daily tasks, and organization-specific settings.

**M02 Boundary (Honest Status):**
- M02 establishes the root `organizations` entity and nullable `users.organization_id` foreign key convention.
- M02 does **NOT** enable partial or misleading Row-Level Security (RLS) policies and does **NOT** claim tenant isolation is active yet.
- **Planned Enforcement (M03, M04, M09):**
  1. Authenticated request context binds active `organization_id` and user role (M03/M04).
  2. Explicit service/repository authorization checks enforce ownership in Python (M09).
  3. PostgreSQL RLS (`ENABLE ROW LEVEL SECURITY` + `FORCE ROW LEVEL SECURITY` using `SET LOCAL app.current_organization_id = ...` per transaction with a non-superuser application DB role) protects every private tenant-owned table introduced in M07/M30/M33/M36.
