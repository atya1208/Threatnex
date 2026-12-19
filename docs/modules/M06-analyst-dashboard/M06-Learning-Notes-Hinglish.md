# M06 — Analyst Dashboard (Learning Notes — Hinglish)

## Yeh Module Kya Karta Hai?
`Analyst Dashboard (M06)` ek real-time control panel hai jo aapki organization (tenant) ke live numbers dikhata hai — koi fake/demo data nahi:
- Total Users aur Active Users
- Active Sessions (jo logout ya expire nahi hue)
- Pichle 7 din ke Audit Events (sirf `admin` ko)
- Database status, latency, aur Alembic schema head (`20261219_0004`)

## Security Kaise Kaam Karti Hai?
1. **Tenant Isolation:** Backend `set_tenant_context(db, org_id, ...)` call karta hai taaki ek org ko doosri org ka data kabhi na dikhe.
2. **Role Check (RBAC):** `analyst` ya `viewer` ko `audit_restricted: true` milta hai aur recent audit events list khali (`[]`) aati hai.
3. **Secret Redaction:** Admin ko dikhne wale audit event `details` par `redact_sensitive()` chalta hai, taaki `password` ya `token` `[REDACTED]` ban jaye.
4. **Safe UI:** `DashboardView.tsx` me koi `innerHTML` nahi hai aur koi auth token `localStorage` me save nahi hota.

## Yaad Rakhne Wali Baat
- Neon ka `neondb_owner` role `rolbypassrls=True` rakhta hai, isliye production runtime app ke liye ek alag **`NOBYPASSRLS`** role banana zaroori hai.
- **M07 (Analyst Workspace)** abhi paused hai jab tak M06/M10 owner sign-off nahi milta.
