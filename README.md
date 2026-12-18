# THREATNEX

**AI-Powered Cyber Threat Intelligence Analyst Workbench**
*Investigate. Correlate. Hunt. Understand.*

> **Current Stage:** `M02 — Database & Migration System` (`v0.2.2`), built incrementally on top of the verified `M01 — Project Foundation` baseline.
> **Quality Gate Notice:** Source code, credential-leakage security hardening, Ruff/Python 3.12+ static fixes (`UP017`, `I001`), Alembic initial schema, React 19 System Status UI, standalone HTML preview, and documentation are packaged. Genuine lockfile generation (`backend/uv.lock`, `frontend/package-lock.json`), live `pytest`/`ruff`/`npm ci`/`tsc`/`eslint`/`vitest`/`vite build`, and live PostgreSQL migration verification remain pending execution in an internet-enabled Python 3.12+ / Node.js / PostgreSQL environment (see `docs/modules/M02-database-migration/M02-Testing-Report.md`).

## Architecture Summary
- **Pattern:** Modular Monolith (single FastAPI backend + single React/Vite frontend)
- **Backend:** Python 3.12+ (3.14 target) + FastAPI + Uvicorn + Pydantic Settings + SQLAlchemy 2.x + Alembic + psycopg 3 (`uv` + `uv.lock`)
- **Frontend:** React 19 + TypeScript + Vite + Responsive browser-first CSS (`npm` + `package-lock.json`)
- **Database:** Native Ubuntu PostgreSQL (no Docker, no Redis, no Kafka, no Elasticsearch)
- **Multi-Tenancy Roadmap:** Hybrid Multi-Tenant — shared threat intelligence + organization-private data enforced in M03, M04, and M09 via explicit authorization checks and PostgreSQL Row-Level Security (RLS).

## Security & Scope Preserved
- Database credentials are never exposed in Pydantic `ValidationError` strings, `errors()`, `json()`, structured logs, or API responses (`hide_input_in_errors=True` + `sanitize_validation_error()`).
- M01 pure ASGI `RequestContextMiddleware`, normalized error envelopes, `.gitignore`, and all 9 M01 documentation files remain untouched.
- M03 Authentication has not been started.
