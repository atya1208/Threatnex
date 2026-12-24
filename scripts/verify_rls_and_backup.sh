#!/usr/bin/env bash
# THREATNEX OPS-01 — RLS Isolation & Backup/Restore Verification Helper
# Security rules: zero hardcoded passwords, never print raw database URLs.
set -euo pipefail

MODE_RLS=0
MODE_BACKUP=0
DB_URL="${THREATNEX_TEST_DATABASE_URL:-}"
RLS_ROLE="threatnex_app_rls_test"

usage() {
  cat <<'EOF'
Usage: scripts/verify_rls_and_backup.sh [--rls-probe] [--backup-probe] [--db-url-env VAR]

Options:
  --rls-probe     Probe NOBYPASSRLS 2-organization tenant isolation in a rolled-back transaction.
  --backup-probe  Run pg_dump --format=custom to a temp file and verify with pg_restore --list.
  --help          Show this help message.

Environment:
  THREATNEX_TEST_DATABASE_URL  PostgreSQL connection URI (libpq format: postgresql://...).
                               Never pass credentials on the command line.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --rls-probe)
      MODE_RLS=1
      shift
      ;;
    --backup-probe)
      MODE_BACKUP=1
      shift
      ;;
    --help|-h)
      usage
      exit 0
      ;;
    *)
      echo "ERROR: Unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [[ "$MODE_RLS" -eq 0 && "$MODE_BACKUP" -eq 0 ]]; then
  usage
  exit 2
fi

MISSING_TOOLS=()
for tool in psql pg_dump pg_restore; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    MISSING_TOOLS+=("$tool")
  fi
done

if [[ "${#MISSING_TOOLS[@]}" -gt 0 ]]; then
  echo "BLOCKED (BLK-02): Missing PostgreSQL client tool(s): ${MISSING_TOOLS[*]}" >&2
  echo "Install on Ubuntu/Debian with:" >&2
  echo "  sudo apt-get update && sudo apt-get install -y postgresql-client" >&2
  exit 10
fi

if [[ -z "$DB_URL" ]]; then
  echo "ERROR: THREATNEX_TEST_DATABASE_URL is not set." >&2
  echo "Export a disposable test database URL before running probes." >&2
  exit 3
fi

# Convert SQLAlchemy dialect prefix to libpq URI if needed (without printing the URL)
LIBPQ_URL="${DB_URL/#postgresql+psycopg:\/\//postgresql://}"

if [[ "$MODE_RLS" -eq 1 ]]; then
  echo "[OPS-01] Running NOBYPASSRLS 2-org isolation probe..."
  psql "$LIBPQ_URL" -v ON_ERROR_STOP=1 --no-psqlrc <<SQL
BEGIN;

DO \$\$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '${RLS_ROLE}') THEN
    CREATE ROLE ${RLS_ROLE} NOLOGIN NOBYPASSRLS NOSUPERUSER NOCREATEDB NOCREATEROLE;
  END IF;
END
\$\$;

GRANT USAGE ON SCHEMA public TO ${RLS_ROLE};
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO ${RLS_ROLE};

INSERT INTO organizations (id, name, slug)
VALUES
  ('00000000-0000-4000-8000-0000000000a1', 'RLS Probe Org A', 'rls-probe-org-a'),
  ('00000000-0000-4000-8000-0000000000b2', 'RLS Probe Org B', 'rls-probe-org-b')
ON CONFLICT DO NOTHING;

INSERT INTO users (id, organization_id, email, role)
VALUES
  ('00000000-0000-4000-7000-0000000000a1', '00000000-0000-4000-8000-0000000000a1', 'rls-a@probe.local', 'analyst'),
  ('00000000-0000-4000-7000-0000000000b2', '00000000-0000-4000-8000-0000000000b2', 'rls-b@probe.local', 'analyst')
ON CONFLICT DO NOTHING;

INSERT INTO analyst_tasks (id, organization_id, owner_user_id, title, status, priority)
VALUES
  ('00000000-0000-4000-9000-0000000000a1', '00000000-0000-4000-8000-0000000000a1', '00000000-0000-4000-7000-0000000000a1', 'Org A Private Task', 'todo', 'high'),
  ('00000000-0000-4000-9000-0000000000b2', '00000000-0000-4000-8000-0000000000b2', '00000000-0000-4000-7000-0000000000b2', 'Org B Private Task', 'todo', 'high')
ON CONFLICT DO NOTHING;

SET LOCAL ROLE ${RLS_ROLE};
SET LOCAL app.current_org_id = '00000000-0000-4000-8000-0000000000a1';

DO \$\$
DECLARE
  org_b_visible INTEGER;
  org_a_visible INTEGER;
BEGIN
  SELECT count(*) INTO org_a_visible FROM analyst_tasks
    WHERE organization_id = '00000000-0000-4000-8000-0000000000a1';
  SELECT count(*) INTO org_b_visible FROM analyst_tasks
    WHERE organization_id = '00000000-0000-4000-8000-0000000000b2';
  IF org_a_visible < 1 THEN
    RAISE EXCEPTION 'RLS FAIL: Org A could not see its own row (count=%)', org_a_visible;
  END IF;
  IF org_b_visible <> 0 THEN
    RAISE EXCEPTION 'RLS FAIL: Org A saw % row(s) belonging to Org B!', org_b_visible;
  END IF;
END
\$\$;

SELECT 'RLS_PROBE_PASS' AS result;
ROLLBACK;
SQL
  echo "[OPS-01] RLS probe completed and rolled back cleanly."
fi

if [[ "$MODE_BACKUP" -eq 1 ]]; then
  echo "[OPS-01] Running pg_dump/pg_restore archive verification..."
  TMP_DUMP="$(mktemp -t threatnex-backup-XXXXXX.dump)"
  cleanup() {
    rm -f "$TMP_DUMP"
  }
  trap cleanup EXIT

  pg_dump --format=custom --no-owner --no-privileges --file="$TMP_DUMP" "$LIBPQ_URL"
  TOC_COUNT="$(pg_restore --list "$TMP_DUMP" | grep -vc '^;' || true)"
  echo "[OPS-01] BACKUP_PROBE_PASS: pg_restore --list verified ${TOC_COUNT} archive entries."
fi
