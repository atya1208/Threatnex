#!/usr/bin/env bash
# THREATNEX — PostgreSQL Backup, Verify & Restore SOP (Ubuntu Linux)
# Runs under the `postgres` admin role so FORCE ROW LEVEL SECURITY tables
# (e.g., ai_assistant_runs) are dumped and verified completely.
#
# Usage:
#   ./scripts/threatnex-db-sop.sh backup
#   ./scripts/threatnex-db-sop.sh verify [path/to/backup.dump]
#   ./scripts/threatnex-db-sop.sh restore <path/to/backup.dump> --confirm
#   ./scripts/threatnex-db-sop.sh list
#
# Environment overrides (zero hardcoded credentials):
#   DB_NAME             Target database name       (default: threatnex_dev)
#   PG_ADMIN_USER       PostgreSQL admin role      (default: postgres)
#   BACKUP_DIR          Archive storage directory  (default: /var/backups/threatnex)
#   RETENTION_DAYS      Backup retention in days   (default: 14, 0 disables pruning)
#   VERIFY_DB_NAME      Scratch DB for verify      (default: threatnex_verify_restore)
#   EXPECTED_TABLES     Baseline public tables     (default: 77)
#   EXPECTED_RLS        Baseline RLS-enabled       (default: 74)
#   EXPECTED_FORCE_RLS  Baseline FORCE RLS         (default: 74)
#   USE_SUDO_POSTGRES   1 = sudo -u postgres       (default: 1)

set -euo pipefail

DB_NAME="${DB_NAME:-threatnex_dev}"
PG_ADMIN_USER="${PG_ADMIN_USER:-postgres}"
BACKUP_DIR="${BACKUP_DIR:-/var/backups/threatnex}"
RETENTION_DAYS="${RETENTION_DAYS:-14}"
VERIFY_DB_NAME="${VERIFY_DB_NAME:-threatnex_verify_restore}"
EXPECTED_TABLES="${EXPECTED_TABLES:-77}"
EXPECTED_RLS="${EXPECTED_RLS:-74}"
EXPECTED_FORCE_RLS="${EXPECTED_FORCE_RLS:-74}"
USE_SUDO_POSTGRES="${USE_SUDO_POSTGRES:-1}"

log()  { printf '[%s] %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*"; }
die()  { printf '[ERROR] %s\n' "$*" >&2; exit 1; }

require_bins() {
  local missing=()
  for bin in psql pg_dump pg_restore sha256sum; do
    if ! command -v "$bin" >/dev/null 2>&1; then
      missing+=("$bin")
    fi
  done
  if ((${#missing[@]} > 0)); then
    die "Missing required tools: ${missing[*]}. Install with: sudo apt-get install -y postgresql-client coreutils"
  fi
}

pg_exec() {
  local tool="$1"
  shift
  if [[ "$USE_SUDO_POSTGRES" == "1" && "$(id -un)" != "$PG_ADMIN_USER" ]]; then
    sudo -u "$PG_ADMIN_USER" "$tool" "$@"
  else
    "$tool" -U "$PG_ADMIN_USER" "$@"
  fi
}

verify_checksum() {
  local dump_file="$1"
  local sum_file="${dump_file}.sha256"
  [[ -f "$dump_file" ]] || die "Backup file not found: $dump_file"
  [[ -f "$sum_file" ]]  || die "Checksum file not found: $sum_file"
  log "Verifying SHA-256 checksum for $dump_file"
  (cd "$(dirname "$dump_file")" && sha256sum -c "$(basename "$sum_file")")
}

latest_dump() {
  local found
  found="$(find "$BACKUP_DIR" -maxdepth 1 -type f -name "${DB_NAME}-*.dump" | sort | tail -n 1 || true)"
  [[ -n "$found" ]] || die "No backups found in $BACKUP_DIR matching ${DB_NAME}-*.dump"
  printf '%s' "$found"
}

cmd_backup() {
  require_bins
  mkdir -p "$BACKUP_DIR"
  if [[ "$USE_SUDO_POSTGRES" == "1" ]] && id -u "$PG_ADMIN_USER" >/dev/null 2>&1; then
    chown "${PG_ADMIN_USER}:${PG_ADMIN_USER}" "$BACKUP_DIR"
  fi
  chmod 750 "$BACKUP_DIR"

  local ts dump_file sum_file toc_count
  ts="$(date -u +%Y%m%dT%H%M%SZ)"
  dump_file="${BACKUP_DIR}/${DB_NAME}-${ts}.dump"
  sum_file="${dump_file}.sha256"

  log "Creating custom-format backup of '${DB_NAME}' as role '${PG_ADMIN_USER}' (FORCE RLS safe)"
  pg_exec pg_dump -Fc --no-acl -d "$DB_NAME" -f "$dump_file"
  chmod 640 "$dump_file"

  log "Generating SHA-256 checksum: $sum_file"
  (cd "$BACKUP_DIR" && sha256sum "$(basename "$dump_file")" > "$(basename "$sum_file")")
  chmod 640 "$sum_file"

  toc_count="$(pg_restore --list "$dump_file" | grep -cvE '^[[:space:]]*(;|$)')"
  log "Backup OK: $dump_file (${toc_count} TOC entries)"

  if [[ "$RETENTION_DAYS" =~ ^[0-9]+$ ]] && ((RETENTION_DAYS > 0)); then
    local pruned
    pruned="$(find "$BACKUP_DIR" -maxdepth 1 -type f \( -name "${DB_NAME}-*.dump" -o -name "${DB_NAME}-*.dump.sha256" \) -mtime "+${RETENTION_DAYS}" -print -delete | wc -l)"
    log "Retention cleanup (>${RETENTION_DAYS} days): removed ${pruned} file(s)"
  else
    log "Retention cleanup disabled (RETENTION_DAYS=${RETENTION_DAYS})"
  fi
}

cmd_verify() {
  require_bins
  local dump_file="${1:-}"
  if [[ -z "$dump_file" ]]; then
    dump_file="$(latest_dump)"
  fi

  verify_checksum "$dump_file"

  local toc_count
  toc_count="$(pg_restore --list "$dump_file" | grep -cvE '^[[:space:]]*(;|$)')"
  log "Archive TOC check passed (${toc_count} entries)"

  [[ "$VERIFY_DB_NAME" != "$DB_NAME" ]] || die "VERIFY_DB_NAME must differ from DB_NAME (${DB_NAME})"

  cleanup_scratch() {
    log "Dropping scratch database '${VERIFY_DB_NAME}'"
    pg_exec psql -d postgres -v ON_ERROR_STOP=1 -c "DROP DATABASE IF EXISTS \"${VERIFY_DB_NAME}\";" >/dev/null 2>&1 || true
  }
  trap cleanup_scratch EXIT

  log "Creating disposable scratch database '${VERIFY_DB_NAME}'"
  pg_exec psql -d postgres -v ON_ERROR_STOP=1 -c "DROP DATABASE IF EXISTS \"${VERIFY_DB_NAME}\";" >/dev/null
  pg_exec psql -d postgres -v ON_ERROR_STOP=1 -c "CREATE DATABASE \"${VERIFY_DB_NAME}\";" >/dev/null

  log "Restoring archive into scratch database '${VERIFY_DB_NAME}'"
  pg_exec pg_restore --no-owner --no-privileges --exit-on-error -d "$VERIFY_DB_NAME" "$dump_file"

  local counts actual_tables actual_rls actual_force
  counts="$(pg_exec psql -d "$VERIFY_DB_NAME" -t -A -F ',' -v ON_ERROR_STOP=1 -c "
    SELECT
      count(*) AS tables,
      count(*) FILTER (WHERE relrowsecurity) AS rls_enabled,
      count(*) FILTER (WHERE relforcerowsecurity) AS force_rls
    FROM pg_class c
    JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE n.nspname = 'public' AND c.relkind = 'r';
  ")"
  IFS=',' read -r actual_tables actual_rls actual_force <<< "$counts"

  log "Scratch DB schema counts: tables=${actual_tables} rls=${actual_rls} force_rls=${actual_force}"
  if [[ "$actual_tables" != "$EXPECTED_TABLES" || "$actual_rls" != "$EXPECTED_RLS" || "$actual_force" != "$EXPECTED_FORCE_RLS" ]]; then
    die "Baseline mismatch! Expected tables=${EXPECTED_TABLES}, rls=${EXPECTED_RLS}, force_rls=${EXPECTED_FORCE_RLS}"
  fi

  log "VERIFY PASS: backup matches THREATNEX baseline (${actual_tables} tables / ${actual_rls} RLS / ${actual_force} FORCE RLS)"
}

cmd_restore() {
  require_bins
  local dump_file="${1:-}"
  local confirm_flag="${2:-}"
  [[ -n "$dump_file" ]] || die "Usage: $0 restore <path/to/backup.dump> --confirm"
  [[ "$confirm_flag" == "--confirm" ]] || die "Refusing destructive restore into '${DB_NAME}' without --confirm flag."

  verify_checksum "$dump_file"

  log "Restoring '${dump_file}' into target database '${DB_NAME}' as role '${PG_ADMIN_USER}'"
  pg_exec pg_restore --clean --if-exists --no-owner --no-privileges --exit-on-error -d "$DB_NAME" "$dump_file"
  log "RESTORE COMPLETE: '${DB_NAME}' restored from '${dump_file}'"
}

cmd_list() {
  [[ -d "$BACKUP_DIR" ]] || { log "Backup directory does not exist yet: $BACKUP_DIR"; exit 0; }
  log "Backups in ${BACKUP_DIR}:"
  ls -lh "$BACKUP_DIR" || true
}

usage() {
  sed -n '2,21p' "$0" | sed 's/^# \{0,1\}//'
}

case "${1:-help}" in
  backup)  shift; cmd_backup "$@" ;;
  verify)  shift; cmd_verify "$@" ;;
  restore) shift; cmd_restore "$@" ;;
  list)    shift; cmd_list "$@" ;;
  help|-h|--help) usage ;;
  *) usage; exit 1 ;;
esac
