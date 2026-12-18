# THREATNEX — Repository Engineering Rules (Mandatory for All AI Coding Agents)

1. **Existing Project Preservation:** Never rewrite THREATNEX from scratch. Preserve M01 (pure ASGI `RequestContextMiddleware`, normalized error envelopes, loopback defaults, `.gitignore`, M01 docs) and M02 (SQLAlchemy 2.x, psycopg 3, Alembic, `Organization`/`User` models, `hide_input_in_errors=True` + `sanitize_validation_error()`, M02 docs).
2. **Strict M02 Gate First:** Before touching M03–M10, run `bash scripts/verify-m02.sh` and confirm genuine `backend/uv.lock`, genuine `frontend/package-lock.json`, Ruff, `pytest`, live PostgreSQL Alembic `upgrade -> downgrade -> upgrade`, `pytest -m postgres_integration`, `npm ci`, `tsc`, `eslint`, `vitest`, and `vite build` all PASS.
3. **Architecture Constraints:** Modular Monolith (React 19 + TypeScript + Vite + Python 3.12+ + FastAPI + SQLAlchemy 2.x + Alembic + native PostgreSQL). No Docker, Kubernetes, Redis, Kafka, Elasticsearch, or paid APIs.
4. **Security Baseline (OWASP Top 10:2025 awareness — never claim certification):**
   - Never expose DB credentials, passwords, or tokens in exceptions, logs, API responses, or Git.
   - Use Argon2id for passwords, HTTP-only SameSite cookies for sessions, CSRF protection, centralized SSRF egress guard, strict input validation, and PostgreSQL RLS + explicit org checks for private tenant tables.
5. **Honest Testing Rule:** Never mark any unexecuted test as PASS. Always record real terminal output in `reports/` and `MXX-Testing-Report.md`.
6. **Documentation Rule:** Maintain beginner-friendly Hinglish learning notes for every module (M03–M10).
7. **Master Execution Prompt:** Follow `AGENT-PHASE1-MASTER-PROMPT.md` step by step.
