# M01 — Project Foundation: Requirements Document

| Field | Value |
| :--- | :--- |
| **Module** | M01 — Project Foundation (`v0.1`) |
| **Phase** | Stage 1 (Core Spine) |
| **Target Environment** | Ubuntu Linux (Intel Core i5-1035G1, 8 GB RAM, mechanical HDD) |
| **Budget** | ₹0 initial cost |
| **Status** | Source packaged; local Ubuntu verification pending |

## 1. Hinglish Summary (Kya Banaya Ja Raha Hai?)
M01 THREATNEX ka clean, lightweight aur cross-platform foundation hai. Is stage par hum database tables, login/RBAC ya threat feeds nahi bana rahe — balki ek disciplined monorepo skeleton bana rahe hain jisme:
- **Backend (`Python + FastAPI + uv`):** Sirf `127.0.0.1` par bind hota hai, typed config load karta hai, structured JSON logs with secret redaction emit karta hai, normalized error responses deta hai, aur `/api/v1/health/live` + `/api/v1/health/ready` serve karta hai.
- **Frontend (`React + TypeScript + Vite`):** Ek single responsive web codebase hai jo desktop, laptop, tablet aur smartphone browsers (Windows, Linux, macOS, Android, iOS) ko support karne ke liye ready hai — future PWA (M45) bina rebuild ke add ho sakega.
- **Multi-Tenant Vision Documented:** Hybrid Multi-Tenant isolation rule (shared intel vs private org data) clearly documented hai, bina premature DB models banaye.

## 2. Scope Control
- **In Scope:** Monorepo structure, FastAPI app factory, typed config, structured JSON logging + redaction, pure ASGI `RequestContextMiddleware`, normalized error envelope, `/health/live` & `/health/ready` (`database: "not_configured"`), minimal responsive React status UI (`Loading`, `Connected`, `Degraded`, `Backend Unreachable`), `.env.example`, `.gitignore`, lint/typecheck/unit test setup, helper scripts, 9 documentation files.
- **Explicitly Out of Scope:** PostgreSQL/Alembic (M02), SSRF/security middleware (M09), Authentication (M03), RBAC (M04), Operations Dashboard UI (M05), Feeds/IOCs/Investigations/Reports/AI/STIX/TAXII/PWA (M11–M45), Docker/Kubernetes/Redis/Elasticsearch/Kafka/Neo4j.

## 3. Acceptance Criteria (16 Mandatory Checks)
1. Monorepo structure exists.
2. Backend installs and starts successfully.
3. Backend binds to `127.0.0.1` by default.
4. Both health endpoints return expected JSON.
5. Frontend dependencies install successfully.
6. Frontend starts successfully.
7. Frontend displays THREATNEX identity.
8. Backend connectivity works.
9. Backend-unavailable state works (never falsely displays Healthy).
10. Python tests pass.
11. Frontend tests pass.
12. Type checking passes.
13. Production frontend build succeeds.
14. `.env` files are excluded from Git.
15. Documentation is complete.
16. Setup instructions are reproducible.
