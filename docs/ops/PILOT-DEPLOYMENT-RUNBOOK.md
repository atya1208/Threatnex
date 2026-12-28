# THREATNEX v2.0.1 — Pilot Deployment, Backup & Ops Runbook

Zero-cost, self-hosted operational guide covering **Local**, **Staging**, and **Ubuntu VPS (Nginx + TLS)** while preserving all **77 PostgreSQL tables**, **74 FORCE RLS policies**, and single-command local launch.

---

## 1. Environment Separation Matrix

| Setting | Local Dev | Staging | Ubuntu VPS (Pilot / Prod) |
| :--- | :--- | :--- | :--- |
| `THREATNEX_ENV` | `dev` | `staging` | `prod` |
| Install Path / User | Working tree | `/opt/threatnex` | `/opt/threatnex` (`atyanand` / service user) |
| Bind Address | `127.0.0.1:8000` | `127.0.0.1:8000` (behind proxy) | `127.0.0.1:8000` (behind Nginx TLS) |
| `THREATNEX_CORS_ORIGINS` | `http://127.0.0.1:5173,http://localhost:5173` | `https://staging.example.org` | `https://threatnex.example.org` |
| `DATABASE_URL` | Optional local PG (`threatnex_dev`) | Isolated staging PG (`threatnex_staging`) | `postgresql+psycopg://threatnex_app:<SECRET>@127.0.0.1:5432/<DB>` (`NOBYPASSRLS`) |
| `THREATNEX_MASTER_KEY` | Optional dev fallback | **Required** (random 32-byte key) | **Required** (random 32-byte key) |
| Secrets File Location | `backend/.env` (untracked) | `/etc/threatnex/threatnex.env` (`0600`) | `/etc/threatnex/threatnex.env` (`0600`) |

> **Systemd Note:** `deploy/systemd/threatnex-scheduler.service` currently reads `EnvironmentFile=/etc/threatnex/backend.env`. On `/opt/threatnex` hosts using `/etc/threatnex/threatnex.env`, either symlink `/etc/threatnex/backend.env -> /etc/threatnex/threatnex.env` or keep both files `0600` and synchronized.

Copy [backend/.env.example](file:///home/atyanand/Downloads/threatnexf/THREATNEX-Codespaces-Bootstrap-v0.2.2/threatnex/backend/.env.example) for overrides. Never commit `.env` files, API keys, or TLS private keys.

---

## 2. Single-Command Local Startup (Preserved)

```bash
python3 run_threatnex.py
```

Serves both the API (`/api/v1/*`) and built React SPA (`frontend/dist`) at `http://127.0.0.1:8000`.

---

## 3. Ubuntu VPS Reverse Proxy (Nginx + TLS)

- Run FastAPI bound to `127.0.0.1:8000` under `systemd` (`WorkingDirectory=/opt/threatnex/backend`, `EnvironmentFile=/etc/threatnex/threatnex.env`).
- Terminate HTTPS in Nginx (Let's Encrypt / certbot) and proxy `/` and `/api/` to `http://127.0.0.1:8000`.
- Forward standard headers: `Host`, `X-Real-IP`, `X-Forwarded-For`, `X-Forwarded-Proto`.
- Enforce strict permissions on env files: `sudo chmod 600 /etc/threatnex/*.env`.

---

## 4. Automated Smoke & Health Checks

Run the read-only smoke check after every deploy or restart:

```bash
BASE_URL=http://127.0.0.1:8000 ./scripts/pilot-smoke-check.sh
```

Or run manually:

```bash
# 1. Backend API health (expect 200)
curl -fsS http://127.0.0.1:8000/api/v1/health

# 2. SPA root served (expect 200 when frontend/dist exists)
curl -fsSI http://127.0.0.1:8000/ | head -n 5

# 3. Masked integration status MUST reject unauthenticated requests (expect 401)
curl -sS -o /dev/null -w "%{http_code}\n" http://127.0.0.1:8000/api/v1/enrichment/integrations-status
```

When authenticated, `GET /api/v1/enrichment/integrations-status` returns masked key suffixes (`****XXXX` or `null`), `encrypted`, `cache_ttl_seconds: 86400`, and `offline_fallback: true` — never raw API keys.

---

## 5. PostgreSQL Backup, Verify & Checksum Bundle (`FORCE RLS` Safe)

Use [scripts/threatnex-db-sop.sh](file:///home/atyanand/Downloads/threatnexf/THREATNEX-Codespaces-Bootstrap-v0.2.2/threatnex/scripts/threatnex-db-sop.sh), which runs under the `postgres` admin role so `FORCE ROW LEVEL SECURITY` tables are dumped completely, verifies SHA-256 checksums, and asserts the **77 tables / 74 RLS / 74 FORCE RLS** baseline:

```bash
# Backup (default DB: threatnex_dev; override with DB_NAME=<target_db>)
sudo EXPECTED_TABLES=77 EXPECTED_RLS=74 EXPECTED_FORCE_RLS=74 \
  ./scripts/threatnex-db-sop.sh backup

# Non-destructive restore verification into scratch DB
sudo EXPECTED_TABLES=77 EXPECTED_RLS=74 EXPECTED_FORCE_RLS=74 \
  ./scripts/threatnex-db-sop.sh verify

# List available archives
sudo ./scripts/threatnex-db-sop.sh list

# Restore (destructive — requires explicit --confirm)
sudo DB_NAME=<target_db> ./scripts/threatnex-db-sop.sh restore /var/backups/threatnex/<file>.dump --confirm
```

### Safe Config + Checksum Bundle Workflow

Archive `/etc/threatnex` metadata/config alongside the database dump with strict permissions and a SHA-256 checksum (do **not** embed plaintext passwords in logs, docs, or git):

```bash
TS="$(date -u +%Y%m%dT%H%M%SZ)"
sudo tar -czf "/var/backups/threatnex/etc-threatnex-${TS}.tar.gz" -C /etc threatnex
sudo chmod 600 "/var/backups/threatnex/etc-threatnex-${TS}.tar.gz"
sudo sha256sum "/var/backups/threatnex/etc-threatnex-${TS}.tar.gz" | \
  sudo tee "/var/backups/threatnex/etc-threatnex-${TS}.tar.gz.sha256" >/dev/null
sudo chmod 600 "/var/backups/threatnex/etc-threatnex-${TS}.tar.gz.sha256"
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
1. Run `threatnex-db-sop.sh backup` and `verify` (confirm `77 / 74 / 74`).
2. Record the current `git rev-parse --short HEAD` commit hash.
3. Pull release, rebuild frontend (`npm run build`), run migrations only if included, and restart `threatnex-backend`.
4. Run `./scripts/pilot-smoke-check.sh`.

---

## 7. Pilot Handoff Verification Checklist

- [ ] **Login-First RBAC Gate:** Unauthenticated visitors see the Login screen; `viewer` is read-only (`403` on writes); privileged settings require `admin`.
- [ ] **Dashboard:** `Start` | `Dashboard` switcher works cleanly; enterprise footer renders only on Dashboard and About Us.
- [ ] **Feed Engine / Global Feed:** Card/table views render cleanly, newest-first sorting is enforced, provenance drawer opens with `Investigate in Hunting Room` (`seed_type=intel_item`) and quick-pivot links (`Threat Actors`, `Malware`, `CVEs`, `Report Studio`).
- [ ] **Hunting Room:** Fullscreen graph portal keeps **`← Exit Fullscreen`** and **`Reset View`** solid and unobstructed; Node Inspector separates `Confidence` vs `Case Severity` and shows relationships/evidence plus Report Draft & Watchlist quick actions.
- [ ] **Report Studio:** Exposes all **21** templates (including `Daily Threat Brief`, `Incident Support Report`, `India Advisory Digest`, `Vulnerability Impact Report`) with DOCX/PDF/HTML export intact.
- [ ] **Notifications & Webhooks:** Evaluation notice reports `rules_evaluated`, `notifications_created`, and outbound `webhooks_sent` counts; rule schemas expose `secret_configured` with zero raw secrets.
- [ ] **Integrations Status:** `GET /api/v1/enrichment/integrations-status` returns **`401`** unauthenticated, and masked keys + `cache_ttl_seconds: 86400` + `offline_fallback: true` when authenticated.
