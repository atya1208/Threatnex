# THREATNEX — GitHub Codespaces Quick Start (Beginner-Friendly)

Aapko manual terminal commands type karne ki zaroorat nahi hai. Is repository me `.devcontainer/` aur automated scripts pehle se configured hain.

## What Just Happened Automatically?
Jab aapne yeh Codespace open kiya, GitHub Codespaces ne automatically:
1. Native **PostgreSQL** install aur start kiya (bina Docker ke).
2. Do alag databases banayi: `threatnex_dev` aur disposable `threatnex_test` (random local passwords ke saath, jo git-ignored `backend/.env` aur `backend/.env.test` me safe hain).
3. **`uv`** install kiya aur `scripts/verify-m02.sh` chala kar:
   - Genuine `backend/uv.lock` aur `frontend/package-lock.json` generate kiye.
   - Backend Ruff, `pytest`, aur live PostgreSQL Alembic migration round-trip test kiya.
   - Frontend `npm ci`, TypeScript check, ESLint, Vitest, aur production build verify kiya.
   - Complete raw test log `reports/m02-verification.log` me save kiya.

## Your Next 3 Simple Actions (No Coding Required)
1. **Check M02 Result (Optional):** Left sidebar me `reports/m02-verification.log` click karein aur bottom par dekhein: `M02 QUALITY GATE: ALL EXECUTED CHECKS PASSED`.
2. **Start the AI Coding Agent:**
   - Top/side toolbar me **Copilot Chat** icon click karein (VS Code Web ke andar built-in).
   - Chat box ke neeche mode selector ko **Agent** par switch karein.
   - Open file `AGENT-PHASE1-MASTER-PROMPT.md` se prompt copy karein, Agent chat me paste karein, aur **Send** press karein.
   - Jab agent terminal command chalane ki permission maange, **Continue / Allow** click karein.
3. **Download Your Completed Phase 1 ZIP:**
   - Agent ke complete hone par left Explorer sidebar me `exports/THREATNEX-Phase1-v1.0.0.zip` par **Right-Click → Download...** karein.
   - Kaam khatam hone par **GitHub → Codespaces → Stop codespace** kar dein taaki aapke free monthly core-hours bache rahein.
