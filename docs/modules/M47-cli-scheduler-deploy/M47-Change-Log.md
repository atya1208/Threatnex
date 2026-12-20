# M47 — Change Log

- **Branch:** `feat/m47-cli-scheduler-deploy` (from `feat/m46-detection-rules-workbench` @ `b154616`).
- **Added:**
  - `backend/app/cli/__init__.py`
  - `backend/app/cli/scheduler.py`
  - `backend/tests/test_cli_scheduler.py`
  - `deploy/systemd/threatnex-scheduler.service`
  - `deploy/systemd/threatnex-scheduler.timer`
  - `docs/DEPLOYMENT-ZERO-COST.md`
  - `docs/modules/M47-cli-scheduler-deploy/*`
- **Updated:**
  - `docs/ROADMAP-STATUS.md`
- **Unchanged:**
  - Zero DB migrations (`20261219_0033`, `58` tables).
  - Zero new Python or npm dependencies.
  - `main` untouched.
