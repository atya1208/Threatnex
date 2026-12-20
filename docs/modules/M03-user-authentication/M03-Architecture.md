# THREATNEX M03 — Authentication Architecture

| Field | Value |
| :--- | :--- |
| **Module** | **M03 — Authentication** |
| **Branch** | `feat/m03-authentication` (branched from `feat/m09-security-foundation` @ `55ceb2c`) |
| **Dependencies** | M01, M02 (`COMPLETE`), M09 (`COMPLETE` unit QA) |
| **Migration** | `20261219_0002_authentication_schema.py` (`down_revision = 20261217_0001`) |

---

## 1. Security & Lifecycle Design
- **Password Storage:** Argon2id (`64 MiB`, `time_cost=3`) via M09 `hash_password()` / `verify_password()` — zero plaintext `password` column. Automatic rehash on login when `needs_rehash()` triggers.
- **Sessions:** Opaque high-entropy token (`threatnex_session` cookie, `HttpOnly`, `SameSite=Lax`, `Secure` when `env == "prod"`). Database table `user_sessions` stores **only SHA-256 hex digests** (`token_hash`, `csrf_token_hash`).
- **CSRF Protection:** Session-bound `csrf_token` sent via `X-CSRF-Token` header on state-changing routes (`POST /api/v1/auth/logout`), verified in constant time (`hmac.compare_digest` via M09 helper).
- **Brute-Force & Lockout:** In-memory sliding-window rate limits (`10/min` on `/login`, `5/min` on `/bootstrap` → HTTP `429`) + database-backed account lockout (`5` consecutive failed logins → `15 min` lockout → HTTP `423 ACCOUNT_LOCKED`).
- **Username Enumeration Mitigation:** Constant-time dummy Argon2id verify when user is absent or has no password hash.
- **One-Time Bootstrap (`workspace_state`):** Singleton row (`id = 1`, `FOR UPDATE` lock) allows initial org + admin creation once; subsequent calls fail closed with HTTP `409 ALREADY_BOOTSTRAPPED`.
- **Hybrid Multi-Tenancy Alignment:** Every `user_sessions` row carries `organization_id`, and `repository.py` performs narrow, fail-closed active-user & unrevoked/unexpired lookups (PostgreSQL RLS policies follow in M04).

---

## 2. API Endpoints (`/api/v1/auth`)
- `GET /status` — workspace bootstrap & session status (safe `configured: false` when DB is unset).
- `POST /bootstrap` — one-time org + admin setup (`201`, rate-limited, `409` if already bootstrapped).
- `POST /login` — Argon2id login (`200`, `401` invalid, `423` locked, `429` rate-limited).
- `POST /logout` — **CSRF-protected** (`403` missing/mismatch), revokes session in DB, clears cookies (`200`).
- `GET /me` — authenticated profile (`200` / `401`); never returns `password_hash` or `token_hash`.
