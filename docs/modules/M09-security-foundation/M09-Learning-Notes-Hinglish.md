# THREATNEX M09 — Learning Notes (Beginner-Friendly Hinglish)

Yeh guide M09 (Security Foundation) ke core concepts ko simple Hinglish me samjhati hai — taaki M03 (Authentication) aur M12 (Threat Feeds) banane se pehle aapko samajh ho ki humara app attacks se kaise bachta hai.

---

## 1. Outbound SSRF Guard (`ssrf.py`) Kya Hai?
- **Problem (SSRF — Server-Side Request Forgery):** Jab future me THREATNEX RSS feeds ya URLs fetch karega, koi attacker URL de sakta hai `http://127.0.0.1:8000` ya `http://169.254.169.254/latest/meta-data/` (cloud metadata) ya redirect ke zariye internal network hit karwa sakta hai.
- **Fix:** `validate_outbound_url()` sirf `http`/`https` allow karta hai, DNS resolve karke check karta hai ki IP **private, loopback, link-local, CGNAT, ya IPv4-mapped internal** to nahi hai. `validate_redirect_target()` har redirect hop ko dobara check karta hai aur max `3` hops limit lagata hai.

## 2. HTTP Security Headers (`headers.py`) Kya Karte Hain?
Har API response par `SecurityHeadersMiddleware` automatically protection headers lagata hai:
- `X-Content-Type-Options: nosniff` — browser MIME-type confusion rokta hai.
- `X-Frame-Options: DENY` — clickjacking (iframe embedding) rokta hai.
- `Content-Security-Policy: default-src 'none'` — API responses me koi unexpected script nahi chal sakti.
- `Permissions-Policy` — camera/mic/location/payment disabled rakhta hai.
- `Strict-Transport-Security` (HSTS) — sirf `env == "prod"` me lagta hai, taaki local HTTP dev break na ho!

## 3. Rate Limiter (`rate_limit.py`) — Bina Redis Ke!
- Redis bhaari hota hai (₹0 / 8 GB RAM constraint), isliye humne lightweight **in-memory Sliding-Window Rate Limiter** banaya hai.
- `max_keys=10_000` bound lagaya hai taaki koi attacker random keys bhej kar RAM bhar na sake.
- Limit cross hone par HTTP **`429 Too Many Requests`** + `Retry-After` header milta hai.

## 4. Argon2id, CSRF & SHA-256 Token Helpers (`crypto.py`)
- **Argon2id:** Password kabhi plaintext me save nahi hota. `argon2-cffi` (64 MiB memory, `time_cost=3`) GPU brute-force attacks ko bahut mehenga bana deta hai.
- **CSRF Token:** `secrets.token_urlsafe(32)` unpredictable token banata hai, aur `hmac.compare_digest` constant-time compare karta hai (timing attacks se bachav).
- **Session Token Hashing:** Future M03 me raw session token sirf user cookie me rahega; DB me sirf uska **SHA-256 digest** save hoga.

## 5. Secret-Safe Logging Checks (`log_safety.py`)
- `find_unredacted_secret_paths()` check karta hai ki log payload me `password`, `token`, `api_key`, `db_url`, ya URI credentials galti se plain text me na reh jayein.
