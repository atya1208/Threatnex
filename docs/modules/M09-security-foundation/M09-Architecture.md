# THREATNEX M09 — Security Foundation Architecture

| Field | Value |
| :--- | :--- |
| **Module** | **M09 — Security Foundation** |
| **Branch** | `feat/m09-security-foundation` (from `feat/m02-lockfile-verification` @ `b86ea4e`) |
| **Baseline Reference** | OWASP Top 10:2025-informed defensive baseline *(no compliance certification claimed)* |
| **Scope Boundary** | Reusable security primitives only — zero M03 auth endpoints, zero M04 RBAC/RLS tables |

---

## 1. Components Implemented (`backend/app/modules/security/`)

1. **`ssrf.py` — Outbound SSRF Guard**
   - Allowlist schemes: `http`, `https` only (blocks `file`, `ftp`, `gopher`, `data`, etc.).
   - Rejects embedded credentials/userinfo (`user:pass@host`), whitespace/control characters, `localhost`, `*.localhost`, `*.local`, `*.internal`, `*.home.arpa`.
   - Resolves DNS and blocks **every** non-global IP: private (`RFC 1918`), loopback, link-local / cloud metadata (`169.254.169.254`), CGNAT (`100.64.0.0/10`), multicast, reserved, unspecified, and IPv4-mapped IPv6 (`::ffff:127.0.0.1`).
   - `validate_redirect_target()` resolves relative `Location` headers via `urljoin()`, caps hops (`max_redirects=3`), and re-validates every hop to prevent redirects to internal IPs.
   - Injectable DNS resolver allows deterministic unit testing without external network calls.

2. **`headers.py` — `SecurityHeadersMiddleware`** (wired into `app/main.py`)
   - Attaches `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: strict-origin-when-cross-origin`, `Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=()`, `Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Resource-Policy: same-origin`.
   - Strict `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'; base-uri 'none'` on API routes (with Swagger/ReDoc path exception in `dev` only).
   - `Strict-Transport-Security` (`max-age=31536000; includeSubDomains`) attached **only** when `env == "prod"` so local HTTP dev is never broken.

3. **`rate_limit.py` — Sliding-Window In-Memory Rate Limiter** (zero Redis required)
   - Thread-safe (`threading.Lock`), bounded (`max_keys=10_000`) sliding-window bucket tracker matching the ₹0 / 8 GB RAM architecture.
   - `make_rate_limit_dependency()` returns HTTP `429` with `Retry-After`, `X-RateLimit-Limit`, `X-RateLimit-Remaining`, `X-Request-ID`, and normalized `RATE_LIMITED` error envelope.

4. **`crypto.py` — Argon2id, CSRF & Session Token Helpers**
   - `argon2-cffi` Argon2id (`time_cost=3`, `memory_cost=65536` / 64 MiB, `parallelism=1`, `hash_len=32`, `salt_len=16`).
   - Fail-closed `verify_password()` and `needs_rehash()` helper.
   - `generate_csrf_token()` (`secrets.token_urlsafe(32)`) + constant-time `verify_csrf_token()` (`hmac.compare_digest`).
   - `generate_session_token()` + `hash_token_sha256()` (for future M03 session persistence — plaintext tokens are never stored in DB).

5. **`log_safety.py` — Secret-Safe Logging Audit Helpers**
   - Reuses `app.core.logging` (`redact_sensitive`, `JsonLogFormatter`) to detect unredacted secret keys or URI credentials (`find_unredacted_secret_paths`), verify redacted payloads (`sanitize_and_verify_log_payload`), and test formatted JSON logs (`format_safe_log_record`).

---

## 2. Known Architectural Limitations (Honest Scope)
- In-memory rate limiting resets on process restart and is single-process only (fits local modular monolith; revisit only if multi-worker deployment is measured necessary).
- DNS resolution checks at validation time reduce SSRF risk; future M12 feed fetchers should also pin HTTP connections to the validated IP where supported to close TOCTOU DNS rebinding completely.
- PostgreSQL Row-Level Security (`FORCE ROW LEVEL SECURITY`) helpers will be added alongside M03/M04 database tables.
