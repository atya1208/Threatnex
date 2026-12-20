# THREATNEX M04 — Learning Notes (Beginner-Friendly Hinglish)

Yeh guide M04 (RBAC, Last-Admin Protection, Session Revocation aur PostgreSQL RLS) ko simple Hinglish me samjhati hai.

---

## 1. RBAC (Role-Based Access Control)
- Har user ke paas ek role hota hai: **`admin`**, **`analyst`**, ya **`viewer`**.
- `admin`: members dekh sakta hai, invite kar sakta hai, role/status badal sakta hai.
- `analyst`: members dekh sakta hai, par modify nahi kar sakta (`403 Forbidden`).
- `viewer`: read-only role — member list bhi nahi dekh sakta (`403 Forbidden`).
- **Fail-closed rule:** Agar role unknown ya blank ho, zero permissions milte hain.

## 2. Fail-Closed PostgreSQL RLS (Row-Level Security)
- Application code ke `WHERE organization_id = ...` ke upar PostgreSQL khud database level par gatekeeper ban jaata hai (`ENABLE` + **`FORCE ROW LEVEL SECURITY`**).
- Agar `app.current_org_id` set nahi hai (missing context), to query **`0` rows** return karegi — Organization A kabhi Organization B ka data nahi dekh sakti.
- Login ke waqt humein org_id pehle se pata nahi hota, isliye **`FOR SELECT` only** narrow `auth_lookup_mode = '1'` policy lagayi gayi hai — usse sirf read ho sakta hai, write/update/delete kabhi nahi!

## 3. Last-Admin Lock (`FOR UPDATE`)
- Sochiye ek org me 2 admins hain aur dono ek hi second me ek-doosre ko demote karne ki koshish karein!
- Bina row-lock ke dono pass ho jaate aur org me **0 admins** bachte.
- `ORDER BY id FOR UPDATE` lock ki wajah se ek transaction wait karegi aur doosra **`409 LAST_ADMIN_PROTECTED`** dekar org ko safe rakhega.

## 4. Instant Session Revocation
- Jaise hi kisi member ko demote ya deactivate kiya jaata hai, same transaction me uski saari active `user_sessions` revoke (`revoked_at = now()`) ho jaati hain — purani cookie turant invalid!

## 5. Confirmation Dialog & Audit Hook
- UI me koi bhi role ya status change seedha API call nahi karta — pehle accessible modal (`Confirm Member Change`) dikhta hai.
- Har invite/role/status event redacted JSON details ke saath `audit_logs` table me record hota hai (full M08 Audit Log UI next module me aayega!).
