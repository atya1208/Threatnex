# M01 — Implementation Prompt Reference

- **Prompt:** THREATNEX — MASTER IMPLEMENTATION PROMPT 01
- **Module:** M01: Project Foundation — Cross-Platform Architecture (`v0.1`)
- **Mode:** Inspect → Plan → Implement → Test → Document
- **Package Artifact:** `THREATNEX-M01-v0.1.zip`
- **Core Mandates Applied:**
  - Single responsive browser-first React/TS/Vite codebase (future PWA in M45).
  - FastAPI + Uvicorn + Pydantic Settings + `uv` backend on `127.0.0.1`.
  - Native Ubuntu PostgreSQL deferred to M02; Hybrid Multi-Tenant architecture documented without premature DB models.
  - Pure ASGI `RequestContextMiddleware` exception-handling fix applied and covered by `backend/tests/test_middleware.py`.
  - Zero fabricated test passes; unexecuted tests strictly marked `NOT TESTED`.
