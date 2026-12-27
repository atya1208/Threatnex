# THREATNEX — Cross-OS Quickstart (Windows / macOS / Linux)

Run THREATNEX locally on a single command with **₹0 licensing cost**.

## Prerequisites
- **Python 3.11+** (recommended: 3.12+)
- **PostgreSQL 15+** (running locally or via Docker/Neon)
- **Node.js 20+** (only needed when rebuilding `frontend/dist`)

## 1-Command Startup

### Linux / macOS
```bash
# Optional: set master encryption key & DB URL
export THREATNEX_MASTER_KEY="change-me-to-a-strong-random-passphrase"
export DATABASE_URL="postgresql+psycopg://threatnex:password@127.0.0.1:5432/threatnex_dev"
export THREATNEX_LICENSE_MODE="dev"

backend/.venv/bin/python run_threatnex.py
```

### Windows (PowerShell)
```powershell
$env:THREATNEX_MASTER_KEY="change-me-to-a-strong-random-passphrase"
$env:DATABASE_URL="postgresql+psycopg://threatnex:password@127.0.0.1:5432/threatnex_dev"
$env:THREATNEX_LICENSE_MODE="dev"

backend\.venv\Scripts\python.exe run_threatnex.py
```

The launcher verifies Python & PostgreSQL connectivity, starts FastAPI on `http://127.0.0.1:8000`, and automatically opens your default desktop browser.

## Offline Ed25519 Licensing (Optional for Commercial Deployments)
```bash
# 1. Generate keypair
backend/.venv/bin/python backend/scripts/generate_license.py keygen

# 2. Issue a client license token
backend/.venv/bin/python backend/scripts/generate_license.py issue \
  --private-key "<PRIVATE_KEY>" \
  --client "Acme SOC" \
  --plan pro \
  --max-users 25 \
  --expires-at "2027-12-31T23:59:59Z"
```
Set `THREATNEX_LICENSE_PUBLIC_KEY` in the server environment and activate the token via **Settings → License & Activation** (or `POST /api/v1/license/activate`).
