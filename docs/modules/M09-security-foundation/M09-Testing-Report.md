# THREATNEX M09 — Testing Report (`feat/m09-security-foundation`)

| Field | Value |
| :--- | :--- |
| **Module** | **M09 — Security Foundation** |
| **Branch** | `feat/m09-security-foundation` (from `feat/m02-lockfile-verification` @ `b86ea4e`; **not pushed yet**) |
| **Test Date (UTC)** | `2026-12-19` |
| **Verdict** | **Unit QA PASS** *(awaiting owner review & push approval)* |

---

## Executed Checks & Exact Results

| # | Command | Status | Exact Output & Exit Code |
| :-: | :--- | :---: | :--- |
| 1 | `uv add "argon2-cffi>=23.1.0"` | **PASS** | Resolved `38` packages; installed `argon2-cffi==25.1.0`, `argon2-cffi-bindings==26.2.0`, `cffi==2.1.1`, `pycparser==3.12`; `backend/uv.lock` updated |
| 2 | `uv run --locked ruff check .` | **PASS** | Initial run caught 1 `E501` (`headers.py:9`) + 1 `I001` (`test_security_foundation.py:12`). Fixed via `ruff check --fix` + `ruff format`. Re-verify: `All checks passed!`, **`EXIT=0`** |
| 3 | `uv run --locked ruff format --check .` | **PASS** | Re-verify: `34 files already formatted`, **`EXIT=0`** |
| 4 | `uv run --locked pytest -v -m "not postgres_integration"` | **PASS** | **`78 passed, 1 deselected, 1 warning in 1.33s`**, **`EXIT=0`** (`34` new M09 tests in `tests/test_security_foundation.py` + `44` existing tests; `1` `postgres_integration` test deselected) |

**Warning recorded (non-blocking):** `StarletteDeprecationWarning: Using httpx with starlette.testclient is deprecated; install httpx2 instead.` (`fastapi/testclient.py:1`).

---

## M09 Coverage Summary (`34` new tests)
- **SSRF Guard (`ssrf.py`):** `13` non-global/mapped/metadata/CGNAT IP block cases, public IP/domain allow case, `12` disallowed URL cases (`file`, `ftp`, `gopher`, userinfo, `localhost`, `.internal`, `.local`, loopback, metadata, IPv6 loopback, control chars), DNS rebinding / mixed internal resolution block, redirect-to-internal block + relative redirect allow + hop-limit enforcement.
- **Security Headers (`headers.py`):** Verified `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, `COOP`, `CORP`, `CSP` on API routes, and `HSTS` present **only** in `prod` (absent in `dev`).
- **Rate Limiter (`rate_limit.py`):** Sliding window limit + remaining count + `Retry-After` + recovery after window + bounded key eviction (`max_keys=2`) + FastAPI `429` `RATE_LIMITED` normalized envelope.
- **Crypto (`crypto.py`):** Argon2id (`$argon2id$`) hash/verify/wrong-password/empty/corrupted fail-closed + `needs_rehash`, CSRF token entropy & constant-time compare, session token SHA-256 hashing.
- **Log Safety (`log_safety.py`):** Secret path detection, `sanitize_and_verify_log_payload`, and `JsonLogFormatter` redaction check for embedded URI credentials and `api_key`.
