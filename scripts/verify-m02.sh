#!/usr/bin/env bash
set -euo pipefail

export PATH="$HOME/.local/bin:$PATH"
REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
REPORT_DIR="$REPO_ROOT/reports"
LOG_FILE="$REPORT_DIR/m02-verification.log"
TEST_ENV_FILE="${THREATNEX_TEST_ENV_FILE:-$REPO_ROOT/backend/.env.test}"
DEV_ENV_FILE="$REPO_ROOT/backend/.env"
mkdir -p "$REPORT_DIR"

# Parse a single KEY=VALUE entry safely using Python (NEVER `source` raw URL files).
# Prints ONLY the requested value on stdout for internal assignment; callers must NEVER echo it.
read_env_value_safe() {
  local env_file="$1"
  local target_key="$2"
  python3 - "$env_file" "$target_key" <<'PY'
import sys
from pathlib import Path

path = Path(sys.argv[1])
target = sys.argv[2]
if not path.is_file():
    sys.exit(0)

for raw_line in path.read_text(encoding="utf-8").splitlines():
    line = raw_line.strip()
    if not line or line.startswith("#") or "=" not in line:
        continue
    if line.startswith("export "):
        line = line[len("export "):].strip()
    key, value = line.split("=", 1)
    if key.strip() != target:
        continue
    val = value.strip()
    if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
        val = val[1:-1]
    print(val, end="")
    sys.exit(0)
PY
}

# Validate a PostgreSQL URL strictly without ever printing credentials or raw URLs.
validate_postgres_url_safe() {
  local label="$1"
  local env_value="$2"
  URL_TO_CHECK="$env_value" python3 - "$label" <<'PY'
import os, sys
from urllib.parse import parse_qs, urlsplit

label = sys.argv[1]
raw = os.environ.get("URL_TO_CHECK", "").strip()
if not raw:
    sys.exit(f"ERROR [{label}]: Connection URL is empty.")
if any(ch.isspace() or ord(ch) < 32 for ch in raw):
    sys.exit(f"ERROR [{label}]: Connection URL contains invalid whitespace or control characters.")

try:
    parsed = urlsplit(raw)
    port = parsed.port
except ValueError:
    sys.exit(f"ERROR [{label}]: Connection URL has an invalid URI or port format.")

if parsed.scheme != "postgresql+psycopg":
    sys.exit(f"ERROR [{label}]: Scheme must be 'postgresql+psycopg://' for psycopg 3 (got '{parsed.scheme or 'none'}').")
if parsed.fragment:
    sys.exit(f"ERROR [{label}]: Connection URL must not contain a URI fragment ('#').")
if parsed.netloc.count("@") > 1:
    sys.exit(f"ERROR [{label}]: Unencoded '@' detected in credentials. URL-encode special characters.")
if "@" in parsed.netloc and not parsed.username:
    sys.exit(f"ERROR [{label}]: Missing username before '@'.")
if not parsed.hostname:
    sys.exit(f"ERROR [{label}]: Missing database hostname.")
if port is not None and not (1 <= port <= 65535):
    sys.exit(f"ERROR [{label}]: Port must be between 1 and 65535.")

db_name = parsed.path.lstrip("/")
if not db_name or "/" in db_name:
    sys.exit(f"ERROR [{label}]: Missing or invalid database name.")

pooled = "-pooler" in parsed.hostname
qkeys = sorted(parse_qs(parsed.query).keys())
print(
    f"Validated [{label}]: scheme={parsed.scheme} host={parsed.hostname} "
    f"port={port or 5432} db={db_name} pooled={pooled} query_keys={qkeys}"
)
if pooled:
    print(f"WARNING [{label}]: Hostname contains '-pooler'. Use a DIRECT endpoint for Alembic migrations.")
PY
}

# Check helper mode for safe offline self-testing (zero DB operations).
if [ "${1:-}" = "--validate-env-only" ]; then
  if [ ! -f "$TEST_ENV_FILE" ]; then
    echo "INFO: Test env file not found: $TEST_ENV_FILE"
    exit 0
  fi
  _url="$(read_env_value_safe "$TEST_ENV_FILE" "THREATNEX_TEST_DATABASE_URL")"
  if [ -z "$_url" ]; then
    echo "INFO: THREATNEX_TEST_DATABASE_URL is absent or empty in $TEST_ENV_FILE"
    exit 0
  fi
  validate_postgres_url_safe "THREATNEX_TEST_DATABASE_URL" "$_url"
  unset _url
  exit 0
fi

# Safely load THREATNEX_TEST_DATABASE_URL without bash `source` or echoing secrets.
if [ -z "${THREATNEX_TEST_DATABASE_URL:-}" ] && [ -f "$TEST_ENV_FILE" ]; then
  THREATNEX_TEST_DATABASE_URL="$(read_env_value_safe "$TEST_ENV_FILE" "THREATNEX_TEST_DATABASE_URL")"
  export THREATNEX_TEST_DATABASE_URL
fi

{
  echo "=== THREATNEX M02 Quality Gate Run ($(date -u +%Y-%m-%dT%H:%M:%SZ)) ==="
  echo "Python: $(python3 --version 2>&1 || true)"
  echo "uv:     $(uv --version 2>&1 || true)"
  echo "Node:   $(node -v 2>&1 || true)"
  echo "npm:    $(npm -v 2>&1 || true)"
  echo "psql:   $(psql --version 2>&1 || echo 'not installed')"
  echo ""

  echo "==> [1/10] Backend: Verify genuine uv.lock & locked install"
  cd "$REPO_ROOT/backend"
  if [ ! -f uv.lock ]; then
    echo "ERROR: backend/uv.lock is missing. Run 'uv lock' intentionally before verification."
    exit 1
  fi
  uv sync --locked --dev

  echo "==> [2/10] Backend: Ruff lint & format check"
  uv run --locked ruff check app alembic tests
  uv run --locked ruff format --check app alembic tests

  echo "==> [3/10] Backend: Unit test suite (pytest -m 'not postgres_integration')"
  uv run --locked pytest -v -m "not postgres_integration"

  echo "==> [4/10] Database: Alembic offline heads & history check"
  uv run --locked alembic heads
  uv run --locked alembic history

  if [ -n "${THREATNEX_TEST_DATABASE_URL:-}" ]; then
    validate_postgres_url_safe "THREATNEX_TEST_DATABASE_URL" "$THREATNEX_TEST_DATABASE_URL"
    echo "==> [5/10] Database: Live PostgreSQL migration round-trip on disposable test DB"
    DATABASE_URL="$THREATNEX_TEST_DATABASE_URL" uv run --locked alembic upgrade head
    DATABASE_URL="$THREATNEX_TEST_DATABASE_URL" uv run --locked alembic downgrade base
    DATABASE_URL="$THREATNEX_TEST_DATABASE_URL" uv run --locked alembic upgrade head
    DATABASE_URL="$THREATNEX_TEST_DATABASE_URL" uv run --locked alembic current

    echo "==> [6/10] Database: Live PostgreSQL integration test (pytest -m postgres_integration)"
    THREATNEX_TEST_DATABASE_URL="$THREATNEX_TEST_DATABASE_URL" uv run --locked pytest -v -m postgres_integration
  else
    echo "==> [5/10] SKIPPED: THREATNEX_TEST_DATABASE_URL not set"
    echo "==> [6/10] SKIPPED: THREATNEX_TEST_DATABASE_URL not set"
  fi

  echo "==> [7/10] Database: Apply latest migrations to dev DB (only if backend/.env configured)"
  if [ -f "$DEV_ENV_FILE" ]; then
    DEV_DB_URL="$(read_env_value_safe "$DEV_ENV_FILE" "DATABASE_URL")"
    if [ -n "$DEV_DB_URL" ]; then
      validate_postgres_url_safe "DATABASE_URL" "$DEV_DB_URL"
      DATABASE_URL="$DEV_DB_URL" uv run --locked alembic upgrade head
      DATABASE_URL="$DEV_DB_URL" uv run --locked alembic current
    else
      echo "Skipping dev DB upgrade (DATABASE_URL is empty in backend/.env)."
    fi
    unset DEV_DB_URL
  else
    echo "Skipping dev DB upgrade (backend/.env not present)."
  fi

  echo "==> [8/10] Backend: Live HTTP /health/live, /health/ready & /system/schema smoke check"
  SMOKE_LOG="$(mktemp)"
  uv run --locked uvicorn app.main:create_app --factory --host 127.0.0.1 --port 8000 >"$SMOKE_LOG" 2>&1 &
  UVICORN_PID=$!
  trap 'kill "$UVICORN_PID" >/dev/null 2>&1 || true; rm -f "$SMOKE_LOG"' EXIT
  sleep 2
  curl -fsS http://127.0.0.1:8000/api/v1/health/live
  echo ""
  curl -fsS http://127.0.0.1:8000/api/v1/health/ready
  echo ""
  curl -fsS http://127.0.0.1:8000/api/v1/system/schema >/dev/null && echo "system/schema: HTTP 200 OK"
  kill "$UVICORN_PID" >/dev/null 2>&1 || true
  wait "$UVICORN_PID" >/dev/null 2>&1 || true
  rm -f "$SMOKE_LOG"
  trap - EXIT

  echo "==> [9/10] Frontend: Verify genuine package-lock.json & clean npm ci"
  cd "$REPO_ROOT/frontend"
  if [ ! -f package-lock.json ]; then
    echo "ERROR: frontend/package-lock.json is missing. Run 'npm install --package-lock-only' intentionally first."
    exit 1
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
