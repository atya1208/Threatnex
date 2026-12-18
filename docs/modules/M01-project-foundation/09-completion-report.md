# M01 — Module Completion Report

- **Module:** M01 — Project Foundation (`v0.1`)
- **Package Deliverable:** `THREATNEX-M01-v0.1.zip`
- **Completion Status:** **NOT COMPLETE — Pending Local Ubuntu Execution, Verification & Git Commit**
- **What Is Ready:**
  - Complete monorepo folder tree and source files for backend, frontend, scripts, and configs.
  - Pure ASGI `RequestContextMiddleware` exception-handling fix + dedicated unit tests (`backend/tests/test_middleware.py`).
  - All 9 M01 documentation artifacts with beginner-friendly Hinglish notes and honest `NOT TESTED` statuses.
- **Required Before Signing Off M01:**
  1. Extract ZIP on Ubuntu (`unzip THREATNEX-M01-v0.1.zip -d ~`).
  2. Install `uv` and Node.js LTS + `npm`.
  3. Generate real `uv.lock` and `package-lock.json` via `uv sync --dev` and `npm install`.
  4. Run `./scripts/check-all.sh` and live browser checks (backend running + backend stopped).
  5. Update `05-test-report.md` with actual PASS/FAIL outputs, commit on `feat/m01-project-foundation`, and record SHA in `08-git-ref.md`.
