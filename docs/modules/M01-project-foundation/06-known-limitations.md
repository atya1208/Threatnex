# M01 — Known Limitations

1. **Lockfiles Generated Locally:** `backend/uv.lock` and `frontend/package-lock.json` are intentionally omitted from this pre-install ZIP rather than fabricated; running `uv sync --dev` and `npm install` on Ubuntu generates accurate lockfiles for your platform.
2. **Tests Not Yet Executed on Target Host:** All runtime, lint, typecheck, and browser checks remain `NOT TESTED` until executed on your Ubuntu laptop.
3. **Missing Host Prerequisites:** `Node.js`, `npm`, and `uv` must be installed in user space before running setup.
4. **Database Not Configured:** PostgreSQL connection, SQLAlchemy models, and Alembic migrations belong to **M02** (`/api/v1/health/ready` honestly reports `database: "not_configured"`).
5. **Not Production-Hardened Yet:** M01 includes loopback bind, explicit CORS, generic error envelopes, and log redaction only. Do NOT expose M01 directly to the internet. Auth (M03), RBAC (M04), security baseline/SSRF (M09), and security testing/hardening (M44) come later. No OWASP compliance is claimed.
6. **Cross-Platform & PWA Caveats (Tracked for M45):**
   - Full PWA manifest, service worker, offline read-only caching, and real-device tests across Windows, Linux, macOS, Android Chrome, and iOS Safari belong to **M45**.
   - iOS Safari enforces stricter storage eviction and home-screen PWA constraints than Android Chrome; identical native OS behavior is not claimed.
