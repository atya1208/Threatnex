# M10 — User Settings (Learning Notes — Hinglish)

## Yeh Module Kya Karta Hai?
`User Settings (M10)` har analyst ki apni preferences PostgreSQL me safely save karta hai:
- **Theme:** `dark` ya `light`
- **Density:** `default` ya `compact` (zyada info ek screen pe dekhne ke liye)
- **Timezone:** Valid IANA timezone (jaise `UTC`, `Asia/Kolkata`)
- **Auto-defang IOCs:** Indicators ko safe format me dikhane ke liye (default `true`)
- **Optional AI Assistant:** Default `false` — core THREATNEX bina AI ke poora kaam karta hai

## Security & Validation
1. **CSRF Protection:** `PATCH /api/v1/settings/me` bina valid `X-CSRF-Token` ke `403` deta hai.
2. **Strict Schema Validation:** Galat timezone (`Mars/Olympus_Mons`), galat theme/density, ya extra fields (`role: "admin"`) Pydantic `422` se turant reject hote hain.
3. **Database RLS:** `user_settings` table par `ENABLE` aur `FORCE ROW LEVEL SECURITY` hai (`user_settings_tenant_isolation`), aur Python side par `set_tenant_context` set hota hai.
4. **Audit Trail:** Jab bhi koi setting badalti hai, `settings.updated` audit log entry banti hai.

## Yaad Rakhne Wali Baat
- Migration `20261219_0004` ka **offline SQL** verify ho chuka hai; live Neon `m02-test` round-trip aur `NOBYPASSRLS` runtime role test abhi pending hai.
- **M07 (Analyst Workspace)** paused hai jab tak M06/M10 sign-off nahi milta.
