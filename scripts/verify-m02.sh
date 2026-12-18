#!/usr/bin/env bash
set -euo pipefail

export PATH="$HOME/.local/bin:$PATH"
REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
REPORT_DIR="$REPO_ROOT/reports"
LOG_FILE="$REPORT_DIR/m02-verification.log"
mkdir -p "$REPORT_DIR"

# Ensure PostgreSQL is running when available
if command -v service >/dev/null 2>&1; then
  sudo service postgresql start >/dev/null 2>&1 || true
fi

# Load disposable test database URL from git-ignored backend/.env.test if present
if [ -z "${THREATNEX_TEST_DATABASE_URL:-}" ] && [ -f "$REPO_ROOT/backend/.env.test" ]; then
  # shellcheck disable=SC1091
  set -a
  source "$REPO_ROOT/backend/.env.test"
  set +a
fi

{
  echo "=== THREATNEX M02 Quality Gate Run ($(date -u +%Y-%m-%dT%H:%M:%SZ)) ==="
  echo "Python: $(python3 --version 2>&1 || true)"
  echo "uv:     $(uv --version 2>&1 || true)"
  echo "Node:   $(node -v 2>&1 || true)"
  echo "npm:    $(npm -v 2>&1 || true)"
  echo "psql:   $(psql --version 2>&1 || true)"
  echo ""

  echo "==> [1/10] Backend: Generate genuine uv.lock & verify locked install"
  cd "$REPO_ROOT/backend"
  uv lock
  uv sync --locked --dev

  echo "==> [2/10] Backend: Ruff lint & format check"
  uv run ruff check app alembic tests
  uv run ruff format --check app alembic tests

  echo "==> [3/10] Backend: Unit test suite (pytest)"
  uv run pytest -v

  echo "==> [4/10] Database: Alembic offline heads & history check"
  uv run alembic heads
  uv run alembic history

  if [ -n "${THREATNEX_TEST_DATABASE_URL:-}" ]; then
    echo "==> [5/10] Database: Live PostgreSQL migration round-trip (upgrade -> downgrade -> upgrade) on threatnex_test"
    DATABASE_URL="$THREATNEX_TEST_DATABASE_URL" uv run alembic upgrade head
    DATABASE_URL="$THREATNEX_TEST_DATABASE_URL" uv run alembic downgrade base
    DATABASE_URL="$THREATNEX_TEST_DATABASE_URL" uv run alembic upgrade head
    DATABASE_URL="$THREATNEX_TEST_DATABASE_URL" uv run alembic current

    echo "==> [6/10] Database: Live PostgreSQL integration test (pytest -m postgres_integration)"
    THREATNEX_TEST_DATABASE_URL="$THREATNEX_TEST_DATABASE_URL" uv run pytest -v -m postgres_integration
  else
    echo "==> [5/10] SKIPPED: THREATNEX_TEST_DATABASE_URL not set"
    echo "==> [6/10] SKIPPED: THREATNEX_TEST_DATABASE_URL not set"
  fi

  echo "==> [7/10] Database: Apply latest migrations to threatnex_dev (if backend/.env configured)"
  if [ -f "$REPO_ROOT/backend/.env" ] && grep -qE '^DATABASE_URL=postgresql\+psycopg://' "$REPO_ROOT/backend/.env"; then
    uv run alembic upgrade head
    uv run alembic current
  else
    echo "Skipping dev DB upgrade (DATABASE_URL not configured in backend/.env)."
  fi

  echo "==> [8/10] Backend: Live HTTP /health/live & /health/ready smoke check"
  uv run uvicorn app.main:create_app --factory --host 127.0.0.1 --port 8000 >/tmp/threatnex-uvicorn-smoke.log 2>&1 &
  UVICORN_PID=$!
  trap 'kill "$UVICORN_PID" >/dev/null 2>&1 || true' EXIT
  sleep 2
  curl -fsS http://127.0.0.1:8000/api/v1/health/live
  echo ""
  curl -fsS http://127.0.0.1:8000/api/v1/health/ready
  echo ""
  kill "$UVICORN_PID" >/dev/null 2>&1 || true
  wait "$UVICORN_PID" >/dev/null 2>&1 || true
  trap - EXIT

  echo "==> [9/10] Frontend: Generate genuine package-lock.json & verify clean npm ci"
  cd "$REPO_ROOT/frontend"
  if [ ! -f package-lock.json ]; then
    npm install --package-lock-only
  fi
  npm ci

  echo "==> [10/10] Frontend: Typecheck, ESLint, Vitest & Production Build"
  npm run typecheck
  npm run lint
  npm run test
  npm run build

  echo ""
  echo "==> Lockfile presence check:"
  ls -lh "$REPO_ROOT/backend/uv.lock" "$REPO_ROOT/frontend/package-lock.json"
  echo "=== M02 QUALITY GATE: ALL EXECUTED CHECKS PASSED ==="
} 2>&1 | tee "$LOG_FILE"
