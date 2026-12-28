# THREATNEX v2.0.1 — Pilot Deployment, Backup & Ops Runbook

Zero-cost, self-hosted operational guide covering **Local**, **Staging**, and **Ubuntu VPS (Nginx + TLS)** while preserving all **77 PostgreSQL tables**, **74 FORCE RLS policies**, and single-command local launch.

---

## 1. Environment Separation Matrix

| Setting | Local Dev | Staging | Ubuntu VPS (Pilot / Prod) |
| :--- | :--- | :--- | :--- |
| `THREATNEX_ENV` | `dev` | `staging` | `prod` |
| Bind Address | `127.0.0.1:8000` | `127.0.0.1:8000` (behind proxy) | `127.0.0.1:8000` (behind Nginx TLS) |
| `THREATNEX_CORS_ORIGINS` | `http://127.0.0.1:5173,http://localhost:5173` | `https://staging.example.org` | `https://threatnex.example.org` |
| `DATABASE_URL` | Optional local PG (`threatnex_dev`) | Isolated staging PG (`threatnex_staging`) | Dedicated PG (`threatnex_prod`, `NOBYPASSRLS`) |
| `THREATNEX_MASTER_KEY` | Optional dev fallback | **Required** (random 32-byte key) | **Required** (random 32-byte key) |
| Secrets File Location | `backend/.env` (untracked) | `/etc/threatnex/backend.env` (`0600`) | `/etc/threatnex/backend.env` (`0600`) |

Copy [backend/.env.example](file:///home/atyanand/Downloads/threatnexf/THREATNEX-Codespaces-Bootstrap-v0.2.2/threatnex/backend/.env.example) for overrides. Never commit `.env` files, API keys, or TLS private keys.

---

## 2. Single-Command Local Startup (Preserved)

```bash
python3 run_threatnex.py
```

Serves both the API (`/api/v1/*`) and built React SPA (`frontend/dist`) at `http://127.0.0.1:8000`.

---

## 3. Ubuntu VPS Reverse Proxy (Nginx + TLS)

- Run FastAPI bound to `127.0.0.1:8000` under `systemd` (see `deploy/systemd/`).
- Terminate HTTPS in Nginx (Let's Encrypt / certbot) and proxy `/` and `/api/` to `http://127.0.0.1:8000`.
- Forward standard headers: `Host`, `X-Real-IP`, `X-Forwarded-For`, `X-Forwarded-Proto`.
- Enforce strict file permissions on `/etc/threatnex/backend.env`: `chmod 600`.

---

## 4. Health Checks

Verify after every deploy or restart:

```bash
# 1. Backend API health
curl -fsS http://127.0.0.1:8000/api/v1/health

# 2. SPA root served (when frontend/dist exists)
curl -fsSI http://127.0.0.1:8000/ | head -n 5

# 3. Masked integration status (authenticated session required)
curl -fsS http://127.0.0.1:8000/api/v1/enrichment/integrations-status
```

---

## 5. PostgreSQL Backup, Verify & Restore (`FORCE RLS` Safe)

Use [scripts/threatnex-db-sop.sh](file:///home/atyanand/Downloads/threatnexf/THREATNEX-Codespaces-Bootstrap-v0.2.2/threatnex/scripts/threatnex-db-sop.sh), which runs under the `postgres` admin role so `FORCE ROW LEVEL SECURITY` tables are dumped completely, verifies SHA-256 checksums, and checks the **77 tables / 74 RLS / 74 FORCE RLS** baseline:

```bash
# Backup (default DB: threatnex_dev, override with DB_NAME=threatnex_prod)
sudo DB_NAME=threatnex_prod ./scripts/threatnex-db-sop.sh backup

# Non-destructive restore verification into scratch DB
sudo DB_NAME=threatnex_prod ./scripts/threatnex-db-sop.sh verify

# List available archives
sudo ./scripts/threatnex-db-sop.sh list

# Restore (destructive — requires explicit --confirm)
sudo DB_NAME=threatnex_prod ./scripts/threatnex-db-sop.sh restore /var/backups/threatnex/<file>.dump --confirm
```

### Configuration Backup

Back up runtime env files securely alongside database dumps (never store unencrypted in public buckets):

```bash
sudo tar -czf /var/backups/threatnex/config-$(date -u +%Y%m%dT%H%M%SZ).tar.gz /etc/threatnex
sudo chmod 600 /var/backups/threatnex/config-*.tar.gz
```

---

## 6. Service Restart & Rollback Notes

```bash
# Restart backend service and confirm clean status
sudo systemctl restart threatnex-backend
sudo systemctl status threatnex-backend --no-pager

# Tail recent logs for startup or RLS/DB issues
sudo journalctl -u threatnex-backend -n 50 --no-pager
```

Before upgrading:
1. Run `threatnex-db-sop.sh backup` and `verify`.
2. Record the current `git rev-parse --short HEAD` commit hash.
3. Pull release, rebuild frontend (`npm run build`), run migrations only if included, and restart `threatnex-backend`.
4. Run the health checks in Section 4.
