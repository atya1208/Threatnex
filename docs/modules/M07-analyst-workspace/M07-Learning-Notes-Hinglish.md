# M07 — Analyst Workspace (Learning Notes — Hinglish)

## Yeh Module Kya Karta Hai?
`Analyst Workspace (M07)` Phase 1 (`M01–M10`) ka aakhri module hai. Isme analysts do kaam kar sakte hain:
1. **Tasks (`analyst_tasks`):** Status (`todo`, `in_progress`, `blocked`, `done`) aur priority (`low`, `medium`, `high`, `critical`) ke saath investigation tasks track karna.
2. **Epistemic Notes (`analyst_notes`):** Har note par saaf label hota hai:
   - `Observed Fact` — jo seedha log/evidence me dikha
   - `Source Claim` — jo kisi report ya feed ne claim kiya
   - `Analyst Assessment` — analyst ka analysis/judgement
   - `Hypothesis` — idea jise abhi verify karna baaki hai

## Dashboard Integration
M06 Dashboard ab real counts dikhata hai: `open_tasks`, `high_priority_tasks`, aur `total_notes` — koi fake number nahi.

## Security Aur Live Database Check
- **RBAC + CSRF:** `viewer` sirf dekh sakta hai (`403` on write); `analyst` aur `admin` hi changes kar sakte hain, aur har `POST`/`PATCH`/`DELETE` par `X-CSRF-Token` zaroori hai.
- **CORS Update:** `main.py` me `DELETE` method add kiya taaki browser preflight delete requests allow kare.
- **Live Neon `m02-test` Round-Trip:** `0003 → 0005 → 0003 → 0005` cleanly PASS hua; `user_settings`, `analyst_tasks`, aur `analyst_notes` teeno par `ENABLE` + `FORCE ROW LEVEL SECURITY` aur policies live verify hui.
- **Honest Blocker (`NOBYPASSRLS`):** Neon ke `neondb_owner` ko test role par `SET ROLE` ki permission nahi mili (`InsufficientPrivilege`), isliye 2-org RLS query isolation test **`BLOCKED`** record kiya gaya hai — bina fake kiye.
