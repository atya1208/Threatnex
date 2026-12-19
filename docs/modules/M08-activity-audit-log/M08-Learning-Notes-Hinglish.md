# THREATNEX M08 — Learning Notes (Beginner-Friendly Hinglish)

- **Audit Log kyun zaroori hai?** Har security-sensitive action (invite, role change, deactivate, session revoke) ka permanent record banta hai — *"kisne, kab, kya, aur kis par kiya"*.
- **Read-Only API:** `/api/v1/audit` par sirf `GET` allowed hai (`POST`/`DELETE` → `405`), aur sirf `admin` dekh sakta hai (`analyst`/`viewer` → `403`).
- **Secret Redaction (Double Safety):** Write ke waqt bhi `redact_sensitive()` chalta hai aur read ke waqt bhi — taaki `password` ya `token` kabhi response me na aaye.
- **RLS + `NOBYPASSRLS` Rule:** `audit_logs` table par `FORCE ROW LEVEL SECURITY` active hai, par Neon ka `neondb_owner` `rolbypassrls=True` hai — isliye runtime app traffic ko hamesha separate `NOBYPASSRLS` role se connect karna zaroori hai!
