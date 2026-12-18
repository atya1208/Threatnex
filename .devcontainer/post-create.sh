#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO_ROOT"

echo "============================================================"
echo " THREATNEX Codespaces Bootstrap — Starting Automated Setup"
echo "============================================================"

# 1. Install uv if not already present (no system Python changes)
if ! command -v uv >/dev/null 2>&1; then
  echo "==> Installing uv..."
  curl -LsSf https://astral.sh/uv/install.sh | sh
fi
export PATH="$HOME/.local/bin:$PATH"

# 2. Ensure Python 3.12+ is available for uv
echo "==> Ensuring Python 3.12+ toolchain via uv..."
uv python install 3.12 >/dev/null 2>&1 || true

# 3. Install native PostgreSQL inside the Codespace (no Docker needed)
if ! command -v psql >/dev/null 2>&1; then
  echo "==> Installing native PostgreSQL..."
  sudo apt-get update -qq
  sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq postgresql postgresql-client zip unzip
fi

echo "==> Starting PostgreSQL service..."
sudo service postgresql start

# 4. Create dedicated non-superuser roles and databases with random local-only passwords
mkdir -p "$REPO_ROOT/reports"

if [ ! -f "$REPO_ROOT/backend/.env" ]; then
  DEV_PASS="$(openssl rand -hex 16)"
  echo "==> Creating threatnex_dev database & role..."
  sudo -u postgres psql -v ON_ERROR_STOP=1 <<SQL
DO \$\$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'threatnex_app') THEN
    CREATE ROLE threatnex_app WITH LOGIN PASSWORD '${DEV_PASS}';
  ELSE
    ALTER ROLE threatnex_app WITH PASSWORD '${DEV_PASS}';
  END IF;
END
\$\$;
SQL
  if ! sudo -u postgres psql -tAc "SELECT 1 FROM pg_database WHERE datname='threatnex_dev'" | grep -q 1; then
    sudo -u postgres createdb -O threatnex_app -E UTF8 threatnex_dev
  fi

  cp "$REPO_ROOT/backend/.env.example" "$REPO_ROOT/backend/.env"
  sed -i "s|^DATABASE_URL=.*|DATABASE_URL=postgresql+psycopg://threatnex_app:${DEV_PASS}@127.0.0.1:5432/threatnex_dev|" "$REPO_ROOT/backend/.env"
  chmod 600 "$REPO_ROOT/backend/.env"
  echo "==> Created git-ignored backend/.env (credentials never committed)."
fi

if [ ! -f "$REPO_ROOT/backend/.env.test" ]; then
  TEST_PASS="$(openssl rand -hex 16)"
  echo "==> Creating disposable threatnex_test database & role..."
  sudo -u postgres psql -v ON_ERROR_STOP=1 <<SQL
DO \$\$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'threatnex_test') THEN
    CREATE ROLE threatnex_test WITH LOGIN PASSWORD '${TEST_PASS}';
  ELSE
    ALTER ROLE threatnex_test WITH PASSWORD '${TEST_PASS}';
  END IF;
END
\$\$;
SQL
  if ! sudo -u postgres psql -tAc "SELECT 1 FROM pg_database WHERE datname='threatnex_test'" | grep -q 1; then
    sudo -u postgres createdb -O threatnex_test -E UTF8 threatnex_test
  fi

  printf 'THREATNEX_TEST_DATABASE_URL=postgresql+psycopg://threatnex_test:%s@127.0.0.1:5432/threatnex_test
' "$TEST_PASS" > "$REPO_ROOT/backend/.env.test"
  chmod 600 "$REPO_ROOT/backend/.env.test"
  echo "==> Created git-ignored backend/.env.test."
fi

if [ ! -f "$REPO_ROOT/frontend/.env" ]; then
  cp "$REPO_ROOT/frontend/.env.example" "$REPO_ROOT/frontend/.env"
fi

chmod +x "$REPO_ROOT/scripts/"*.sh "$REPO_ROOT/.devcontainer/"*.sh

# 5. Automatically run the full M02 Quality Gate once on container creation
echo "==> Running automated M02 Lockfile & Verification Gate..."
if ! bash "$REPO_ROOT/scripts/verify-m02.sh"; then
  echo "WARNING: M02 verification reported an issue. Review reports/m02-verification.log."
fi

echo "============================================================"
echo " THREATNEX Codespaces Bootstrap Finished!"
echo " Open CODESPACES-START-HERE.md to hand off Phase 1 to the agent."
echo "============================================================"
