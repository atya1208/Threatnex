# THREATNEX M02 — Local Ubuntu Installation & Setup Guide

> **Hardware Target:** Ubuntu Linux | Intel Core i5-1035G1 | 8 GB RAM | Mechanical HDD | ₹0 budget (No Docker).

## Step 1 — Install Native PostgreSQL on Ubuntu
```bash
sudo apt update
sudo apt install -y postgresql postgresql-contrib
sudo systemctl enable --now postgresql
sudo systemctl status postgresql --no-pager
psql --version
```

## Step 2 — Create Dedicated Non-Superuser App Role & Databases
Create separate `threatnex_dev` and disposable `threatnex_test` databases (never run destructive tests against `threatnex_dev`):
```bash
sudo -u postgres psql <<'SQL'
CREATE ROLE threatnex_app WITH LOGIN PASSWORD 'REPLACE_WITH_STRONG_LOCAL_PASSWORD';
CREATE DATABASE threatnex_dev OWNER threatnex_app ENCODING 'UTF8';

CREATE ROLE threatnex_test WITH LOGIN PASSWORD 'REPLACE_WITH_STRONG_TEST_PASSWORD';
CREATE DATABASE threatnex_test OWNER threatnex_test ENCODING 'UTF8';
SQL
```
*(Verify local loopback authentication in `/etc/postgresql/*/main/pg_hba.conf` uses `scram-sha-256` for `127.0.0.1/32` and `::1/128`, and `listen_addresses = 'localhost'` in `postgresql.conf`.)*

## Step 3 — Conservative 8 GB RAM / Mechanical HDD PostgreSQL Tips
Keep PostgreSQL light so your IDE, browser, Vite, and Uvicorn fit comfortably in 8 GB RAM:
- Keep `DATABASE_POOL_SIZE=5` and `DATABASE_MAX_OVERFLOW=5` in `backend/.env`.
- Optional modest PostgreSQL tuning in `/etc/postgresql/<ver>/main/conf.d/threatnex-local.conf`:
  ```ini
  shared_buffers = 256MB
  work_mem = 4MB
  maintenance_work_mem = 64MB
  max_connections = 40
  ```
  Restart PostgreSQL after adding a conf drop-in: `sudo systemctl restart postgresql`.

## Step 4 — Extract Package & Install Backend + Frontend Dependencies
```bash
unzip THREATNEX-M02-v0.2.2.zip -d ~
cd ~/threatnex

# Backend (creates .venv + real uv.lock)
cd backend
cp -n .env.example .env
# Edit backend/.env and set DATABASE_URL=postgresql+psycopg://threatnex_app:<PASSWORD>@127.0.0.1:5432/threatnex_dev
uv sync --dev

# Apply M02 initial migration
uv run alembic upgrade head

# Frontend (creates real package-lock.json)
cd ../frontend
cp -n .env.example .env
npm install
```

## Step 5 — Start Services (Two Terminals, Sequential)
- **Terminal 1 (Backend on `127.0.0.1:8000`):** `cd ~/threatnex && ./scripts/dev-backend.sh`
- **Terminal 2 (Frontend on `127.0.0.1:5173`):** `cd ~/threatnex && ./scripts/dev-frontend.sh`
- Open `http://127.0.0.1:5173` and inspect the **System & Database Status** panel.
