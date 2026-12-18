# M01 — Test & Acceptance Report

> **Honest Verification Notice:** All execution-dependent acceptance checks below are marked `NOT TESTED` because tests must be executed on your Ubuntu laptop (no test results have been fabricated). Only static Python AST syntax checks were run while building the ZIP artifact.

| # | Acceptance Criterion | Status | Exact Command / Local Verification Step |
| :-: | :--- | :---: | :--- |
| 1 | Monorepo structure exists | NOT TESTED | `unzip THREATNEX-M01-v0.1.zip -d ~ && ls -la ~/threatnex` |
| 2 | Backend installs and starts successfully | NOT TESTED | `cd ~/threatnex/backend && cp -n .env.example .env && uv sync --dev && ../scripts/dev-backend.sh` |
| 3 | Backend binds to `127.0.0.1` by default | NOT TESTED | `ss -tlnp \| grep 8000` |
| 4 | Both health endpoints return expected JSON | NOT TESTED | `curl -s http://127.0.0.1:8000/api/v1/health/live && echo "" && curl -s http://127.0.0.1:8000/api/v1/health/ready` |
| 5 | Frontend dependencies install successfully | NOT TESTED | `cd ~/threatnex/frontend && cp -n .env.example .env && npm install` |
| 6 | Frontend starts successfully | NOT TESTED | `cd ~/threatnex && ./scripts/dev-frontend.sh` |
| 7 | Frontend displays THREATNEX identity | NOT TESTED | Open `http://127.0.0.1:5173` in browser |
| 8 | Backend connectivity works | NOT TESTED | Confirm status badge shows `Connected` and `Database (M02): not_configured` |
| 9 | Backend-unavailable state works | NOT TESTED | Stop backend (`Ctrl+C`), click `Re-check Status`, confirm `Backend Unreachable` + alert banner |
| 10 | Python tests pass (`pytest` incl. middleware 500 test) | NOT TESTED | `cd ~/threatnex/backend && uv run pytest -v` |
| 11 | Frontend tests pass (`vitest`) | NOT TESTED | `cd ~/threatnex/frontend && npm run test` |
| 12 | Type checking passes (`tsc --noEmit`) | NOT TESTED | `cd ~/threatnex/frontend && npm run typecheck` |
| 13 | Production frontend build succeeds (`vite build`) | NOT TESTED | `cd ~/threatnex/frontend && npm run build` |
| 14 | `.env` files are excluded from Git | NOT TESTED | `cd ~/threatnex && git init -b main && git check-ignore -v backend/.env frontend/.env` |
| 15 | Documentation is complete (9 artifacts) | PARTIAL | All 9 files exist in ZIP; `05`, `08`, `09` await local test outputs & Git commit SHA |
| 16 | Setup instructions are reproducible | NOT TESTED | Verify clean walkthrough on Ubuntu i5 / 8 GB RAM laptop |
