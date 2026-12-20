# M47 — Architecture (`Zero-Infra CLI Scheduler & ₹0 Deployment Runbook`)

## Objective
Enable automated periodic ingestion, TAXII polling, and notification evaluation without introducing Redis, Celery, Kafka, Docker, or paid worker infrastructure.

## Components
1. **`backend/app/cli/scheduler.py` (`python -m app.cli.scheduler`)**
   - Tasks: `feeds` (M12), `taxii` (M41), `notifications` (M43), or `all`.
   - Flags: `--task`, `--org-id`, `--dry-run`, `--max-items` (`1..200`, default `25`).
   - Tenant isolation: calls `set_tenant_context(db, org_id, actor_role="admin")` before every org-scoped query and re-binds before each per-source/connection commit, then clears via `clear_tenant_context(db)` in `finally`.
   - Error isolation: per-source, per-connection, and per-org `try/except` with `db.rollback()` so a single failure never crashes the batch.
   - Redaction: `sanitize_error()` redacts sensitive tokens and strips URL userinfo (`user:pass@`) before writing JSON stdout or logs.
2. **`deploy/systemd/`**
   - `threatnex-scheduler.service`: hardened `oneshot` unit running as non-root `threatnex` user with `EnvironmentFile=/etc/threatnex/backend.env`, `NoNewPrivileges=true`, `PrivateTmp=true`, `ProtectSystem=strict`, `MemoryMax=512M`.
   - `threatnex-scheduler.timer`: hourly trigger with `RandomizedDelaySec=120` and `Persistent=true`.
3. **`docs/DEPLOYMENT-ZERO-COST.md`**
   - Step-by-step ₹0 deployment runbook: Neon PG 18.7 migrations, `NOBYPASSRLS` runtime role SQL (`BLK-01`), `verify_rls_and_backup.sh` (`BLK-01`/`BLK-02`), FastAPI hosting (Render/Fly.io or Ubuntu `systemd`), and static PWA hosting (Cloudflare Pages / Netlify / GitHub Pages).

## Database Impact
- **None.** Head revision remains `20261219_0033` (`58` tables).
