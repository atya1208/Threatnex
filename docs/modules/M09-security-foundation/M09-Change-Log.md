# THREATNEX M09 — Change Log (`feat/m09-security-foundation`)

## 2026-12-19 — Initial M09 Security Foundation Implementation (Unpushed — Pending Review)
- **Branch:** Created `feat/m09-security-foundation` from `feat/m02-lockfile-verification` (`b86ea4e`).
- **Dependency Added:** `argon2-cffi>=23.1.0` (`25.1.0` resolved & pinned in `backend/uv.lock`).
- **Added `backend/app/modules/security/`:**
  - `ssrf.py` — outbound SSRF guard (scheme allowlist, DNS + IP blocklist incl. IPv4-mapped IPv6/CGNAT/metadata, redirect validator & hop limit).
  - `headers.py` — `SecurityHeadersMiddleware` (wired into `app/main.py`; HSTS in `prod` only).
  - `rate_limit.py` — thread-safe bounded sliding-window rate limiter & FastAPI `429` hook.
  - `crypto.py` — Argon2id password hashing, constant-time CSRF verification, SHA-256 session token helper.
  - `log_safety.py` — secret-safe logging audit helpers reusing `app.core.logging`.
- **Tests:** Added `backend/tests/test_security_foundation.py` covering SSRF, security headers, rate limiting, Argon2id, CSRF/session tokens, and secret-safe logging.
- **Docs:** Added `M09-Architecture.md`, `M09-Learning-Notes-Hinglish.md`, `M09-Testing-Report.md`, and `M09-Change-Log.md`.
- **Scope Preserved:** Zero M03 auth endpoints or M04 RBAC/RLS tables started.
