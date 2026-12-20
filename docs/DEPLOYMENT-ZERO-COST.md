# THREATNEX — ₹0 Production Deployment Runbook (`docs/DEPLOYMENT-ZERO-COST.md`)

A production-safe, **₹0 budget** deployment guide for the THREATNEX Modular Monolith (**zero Redis, zero Celery, zero Kafka, zero Docker, zero paid APIs**).

---

## 1. Neon PostgreSQL 18.7 Setup & `NOBYPASSRLS` Runtime Role (`BLK-01`)

THREATNEX enforces fail-closed multi-tenant isolation using `ENABLE` + `FORCE ROW LEVEL SECURITY` on all tenant-scoped tables. **Never run the FastAPI backend as the Neon owner role (`neondb_owner`, which has `rolbypassrls=true`).**

### Step 1 — Run Alembic migrations as the owner role (direct, non-pooled URL)
```bash
cd backend
export THREATNEX_DATABASE_URL="postgresql+psycopg://<OWNER_USER>:<OWNER_PASSWORD>@<DIRECT_NEON_HOST>/neondb?sslmode=require"
uv run --locked alembic upgrade head
```
Expected head: `20261219_0033` (`58` tables including `alembic_version`).

### Step 2 — Provision a least-privilege `NOBYPASSRLS` runtime role
Execute as the Neon database owner (`psql` or Neon SQL Editor):
```sql
CREATE ROLE threatnex_app LOGIN PASSWORD '<STRONG_RANDOM_PASSWORD>'
  NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;

GRANT CONNECT ON DATABASE neondb TO threatnex_app;
GRANT USAGE ON SCHEMA public TO threatnex_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO threatnex_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO threatnex_app;

ALTER DEFAULT PRIVILEGES IN SCHEMA public
  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO threatnex_app;
ALTER DEFAULT PRIVILEGES IN SCHEMA public
  GRANT USAGE, SELECT ON SEQUENCES TO threatnex_app;
```
Verify:
```sql
SELECT rolname, rolsuper, rolbypassrls FROM pg_roles WHERE rolname = 'threatnex_app';
-- Expected: rolsuper = false, rolbypassrls = false
```

> **Note:** Point the runtime API and `threatnex-scheduler.service` to the `threatnex_app` role. Keep the owner role strictly for Alembic migrations.

---

## 2. Verify RLS Isolation & Backup/Restore (`BLK-01` & `BLK-02`)

Install PostgreSQL client utilities on Ubuntu/Debian:
```bash
sudo apt-get install -y postgresql-client
```
Run the shipped verification script against a **disposable test database** (never production):
```bash
THREATNEX_TEST_DATABASE_URL="postgresql+psycopg://<TEST_USER>:<TEST_PASS>@<DIRECT_HOST>/<TEST_DB>?sslmode=require" \
  ./scripts/verify_rls_and_backup.sh --rls-probe --backup-probe
```
- `--rls-probe`: confirms `NOBYPASSRLS` prevents Org A from reading Org B's rows across org-private `FORCE RLS` tables.
- `--backup-probe`: runs `pg_dump --format=custom`, checks integrity with `pg_restore --list`, and cleans up temp artifacts.

---

## 3. Backend Deployment (FastAPI)

### Required Environment Variables
Never commit `.env` files or secrets to Git. Set these in your host's secret manager or `/etc/threatnex/backend.env` (`chmod 600`):

| Variable | Example / Notes |
| :--- | :--- |
| `THREATNEX_ENV` | `prod` — accepted values: `dev`, `test`, `prod` (`backend/app/core/config.py:112`). Setting `prod` **automatically** enables `Strict-Transport-Security` (HSTS) and `Secure` flags on session/CSRF cookies (`auth/router.py`, `security/headers.py`). Do **not** use `production` (rejected at startup). |
| `DATABASE_URL` *(or `THREATNEX_DATABASE_URL`)* | `postgresql+psycopg://threatnex_app:<PASS>@<HOST>/neondb?sslmode=require` (both names accepted via `AliasChoices`) |
| `THREATNEX_CORS_ORIGINS` | `https://your-frontend.pages.dev` (exact origin, comma-separated, no `*`; `THREATNEX_` prefix is required) |
| `THREATNEX_TRUSTED_PROXY_CIDRS` | *(Optional, default empty = trust none)* Comma-separated CIDRs of your reverse proxy (e.g. `127.0.0.1/32` for local Caddy/Nginx). Required behind a reverse proxy so `SlidingWindowRateLimiter` identifies real client IPs without trusting spoofed `X-Forwarded-For` headers. |
| *(Optional)* Provider keys | Referenced **only** by uppercase env var name in DB (`ABUSECH_AUTH_KEY`, etc.) |

> **Session cookie note:** There is no separate `SESSION_COOKIE_SECURE` setting in `Settings`. Cookie `Secure` flags (`HttpOnly`, `SameSite=Lax`, `Secure`) are derived strictly from `THREATNEX_ENV=prod`. Always terminate HTTPS in front of FastAPI when running with `THREATNEX_ENV=prod`.

### Option A — Render / Fly.io Free Tier
- Build command: `uv sync --locked --no-dev`
- Start command: `uv run --locked uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8000}`
- Health check path: `/api/v1/health/live`

### Option B — Ubuntu `systemd` + Reverse Proxy (Caddy / Nginx)
Install the backend under `/opt/threatnex/backend` owned by a non-root `threatnex` user, terminate TLS at Caddy or Nginx, and proxy `/api/` to `127.0.0.1:8000`.

---

## 4. Zero-Infra CLI Scheduler (`systemd` Timer — No Redis/Celery)

Copy the shipped unit templates:
```bash
sudo cp deploy/systemd/threatnex-scheduler.service /etc/systemd/system/
sudo cp deploy/systemd/threatnex-scheduler.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now threatnex-scheduler.timer
```
Test safely with `--dry-run` (zero DB mutations, zero outbound HTTP calls):
```bash
cd /opt/threatnex/backend
sudo -u threatnex env $(grep -v '^#' /etc/threatnex/backend.env | xargs) \
  uv run --locked python -m app.cli.scheduler --task all --dry-run --max-items 25
```
Check timer schedule & logs:
```bash
systemctl list-timers threatnex-scheduler.timer
journalctl -u threatnex-scheduler.service -n 50 --no-pager
```

---

## 5. Frontend Static PWA Deployment (`frontend/dist`)

Build the production bundle (outputs `frontend/dist` with `manifest.webmanifest`, `sw.js`, and chunked assets):
```bash
cd frontend
npm ci
npm run build
```
Host `frontend/dist` on **Cloudflare Pages**, **Netlify**, or **GitHub Pages** (all ₹0 tiers):
- **SPA Fallback:** Serve `index.html` for unknown client routes (hash routing `#/...` works out of the box even on GitHub Pages without rewrites).
- **API & CORS:** Set `VITE_API_BASE_URL` (or configure a same-origin `/api/` proxy rule on Cloudflare Pages/Netlify) so `HttpOnly` session cookies and CSRF headers work securely over HTTPS.
- **Security Check:** Verify `Content-Security-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, and `Referrer-Policy: no-referrer` on API responses.

---

## 6. Pre-Launch Checklist
- [ ] `alembic current` matches `20261219_0033` (`58` tables).
- [ ] Runtime API & scheduler use `NOBYPASSRLS` role (`threatnex_app`), **not** owner.
- [ ] `verify_rls_and_backup.sh --rls-probe --backup-probe` PASS on disposable DB.
- [ ] `./scripts/dev_smoke.sh` exits `0` (`0` prod npm vulnerabilities).
- [ ] `threatnex-scheduler.service` tested with `--dry-run`.
- [ ] Zero raw secrets in Git, frontend bundles, or `localStorage`.
