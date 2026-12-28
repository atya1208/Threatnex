# THREATNEX v2.0.1 — Beginner IP-Only Ubuntu VPS Deployment Guide (No Domain)

> [!WARNING]
> **HTTP-Only Demo Warning:** Deploying over plain `http://<VPS_PUBLIC_IP>` without a domain and TLS certificate transmits login credentials, session cookies, and intelligence data unencrypted. Use this guide strictly for **private/internal testing or temporary demos**. Before any pilot or production use, attach a domain and enable HTTPS via Certbot/Let's Encrypt (see [PILOT-DEPLOYMENT-RUNBOOK.md](./PILOT-DEPLOYMENT-RUNBOOK.md)).

---

## 1. Why Generic Node/PM2/Prisma Guides Do Not Apply

Generic full-stack VPS tutorials assume a Node.js backend (`pm2`, `prisma`, port `3000`). **THREATNEX v2.0.1** uses a different stack:

| Generic Node Guide | Actual THREATNEX v2.0.1 Stack |
| :--- | :--- |
| `pm2 start server.js` | `systemd` service (`threatnex.service`) running Python `.venv` + `run_threatnex.py` |
| `npx prisma migrate deploy` | Alembic / PostgreSQL (**77 public tables**, **74 `FORCE RLS` policies**, `NOBYPASSRLS` app role) |
| Port `3000` | FastAPI + static `frontend/dist` served together on **`127.0.0.1:8000`** |
| Next.js / Express SSR | Pre-built Vite React SPA in `frontend/dist` |

Do **not** install PM2 or Prisma, and do **not** alter the existing **77 tables** or **74 `FORCE RLS` policies**.

---

## 2. Install Prerequisites (Ubuntu 22.04 / 24.04)

```bash
sudo apt-get update && sudo apt-get install -y \
  git curl nginx ufw python3 python3-venv python3-pip postgresql-client nodejs npm
```

---

## 3. Clone Repository & Build Stack

```bash
sudo mkdir -p /opt/threatnex
sudo chown "$USER":"$USER" /opt/threatnex
git clone https://github.com/atya1208/Threatnex.git /opt/threatnex
cd /opt/threatnex

# Backend Python virtualenv
python3 -m venv backend/.venv
backend/.venv/bin/pip install --upgrade pip
backend/.venv/bin/pip install -r backend/requirements.txt

# Frontend production bundle (outputs to frontend/dist)
cd /opt/threatnex/frontend
npm ci
npm run build
```

---

## 4. Configure Environment File (Zero Secrets in Git)

```bash
sudo mkdir -p /etc/threatnex
sudo cp /opt/threatnex/backend/.env.example /etc/threatnex/threatnex.env
sudo chmod 600 /etc/threatnex/threatnex.env
```

Edit `/etc/threatnex/threatnex.env` and set:
- `THREATNEX_ENV=prod`
- `THREATNEX_HOST=127.0.0.1`
- `THREATNEX_PORT=8000`
- `DATABASE_URL=postgresql+psycopg://threatnex_app:<STRONG_PASSWORD>@<HOST>:5432/<DB_NAME>` (local PostgreSQL or Neon; keep `NOBYPASSRLS` on `threatnex_app`)
- `THREATNEX_MASTER_KEY=<RANDOM_32BYTE_KEY>`
- `THREATNEX_CORS_ORIGINS=http://<VPS_PUBLIC_IP>`

If also running the scheduler unit (`deploy/systemd/threatnex-scheduler.service`), symlink:

```bash
sudo ln -sf /etc/threatnex/threatnex.env /etc/threatnex/backend.env
```

---

## 5. Create `systemd` Service (`threatnex.service`)

Create `/etc/systemd/system/threatnex.service`:

```ini
[Unit]
Description=THREATNEX v2.0.1 API & SPA (127.0.0.1:8000)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=atyanand
WorkingDirectory=/opt/threatnex
EnvironmentFile=/etc/threatnex/threatnex.env
ExecStart=/opt/threatnex/backend/.venv/bin/python /opt/threatnex/run_threatnex.py
Restart=on-failure
RestartSec=5
NoNewPrivileges=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
```

Enable and start:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now threatnex.service
sudo systemctl status threatnex.service --no-pager
```

---

## 6. Configure Nginx Reverse Proxy (IP-Only HTTP Demo)

Create `/etc/nginx/sites-available/threatnex`:

```nginx
server {
    listen 80;
    server_name _;

    location / {
        proxy_pass http://127.0.0.1:8000;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

Enable Nginx and reload:

```bash
sudo ln -sf /etc/nginx/sites-available/threatnex /etc/nginx/sites-enabled/threatnex
sudo rm -f /etc/nginx/sites-enabled/default
sudo nginx -t
sudo systemctl reload nginx
```

---

## 7. Firewall (`ufw`)

Allow SSH and HTTP only (keep port `8000` and PostgreSQL `5432` closed externally):

```bash
sudo ufw allow OpenSSH
sudo ufw allow 80/tcp
sudo ufw --force enable
sudo ufw status
```

---

## 8. Post-Deploy Verification

Replace `<VPS_PUBLIC_IP>` with your server's IP (or test against `127.0.0.1:8000`):

```bash
BASE="http://<VPS_PUBLIC_IP>"

# 1. API health check -> expect 200
curl -sS -o /dev/null -w "health: %{http_code}\n" "${BASE}/api/v1/health"

# 2. Built Vite SPA root -> expect 200
curl -sS -o /dev/null -w "spa: %{http_code}\n" "${BASE}/"

# 3. Protected catalog endpoints -> expect 401 when unauthenticated
curl -sS -o /dev/null -w "catalog-v2 (unauth): %{http_code}\n" "${BASE}/api/v1/sources/catalog-v2"
curl -sS -o /dev/null -w "workbench-catalog (unauth): %{http_code}\n" "${BASE}/api/v1/reports/workbench/catalog"
curl -sS -o /dev/null -w "integrations-status (unauth): %{http_code}\n" "${BASE}/api/v1/enrichment/integrations-status"
```

---

## 9. Troubleshooting Commands

```bash
# Service status & live logs
sudo systemctl status threatnex.service --no-pager
sudo journalctl -u threatnex.service -n 100 --no-pager

# Confirm FastAPI is listening locally on 127.0.0.1:8000
ss -tlnp | grep 8000

# Nginx syntax & error log
sudo nginx -t
sudo tail -n 50 /var/log/nginx/error.log

# Database backup & FORCE RLS baseline check (77 / 74 / 74)
sudo EXPECTED_TABLES=77 EXPECTED_RLS=74 EXPECTED_FORCE_RLS=74 \
  /opt/threatnex/scripts/threatnex-db-sop.sh verify
```
