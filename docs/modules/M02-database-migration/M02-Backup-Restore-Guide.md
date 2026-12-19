# THREATNEX M02 — PostgreSQL Backup & Restore Guide

> **Governance Note:** This guide satisfies the documentation portion of the Roadmap Phase 1 exit criterion (*"Database migrations and a basic backup/restore procedure are documented and tested"*). **Live execution testing requires a real PostgreSQL environment and is currently `PENDING` until live DB access is available.**
>
> **Safety Rule:** Every `pg_dump`, `pg_restore`, and `psql` command below requires a **real PostgreSQL server** (native Ubuntu PostgreSQL or an isolated Neon branch). **Never** run destructive restore commands (`--clean`, `DROP DATABASE`, etc.) against a production or personal database.

---

## 1. Prerequisites & Safe Environment Setup

- **Tools (requires native PostgreSQL client):** `pg_dump`, `pg_restore`, `psql`, `sha256sum`
- **Backup directory (Git-ignored):** Create a private folder outside Git or inside a Git-ignored path (`backups/`, `*.dump`, `*.sql` are excluded from commits — always double-check `git status`).
- **Keep passwords out of command lines & shell history:** Use `PGPASSFILE` (`~/.pgpass` with mode `600`) or prompt securely (`read -r -s`) instead of passing passwords inline in commands.

```bash
# [LOCAL SHELL — NO DB REQUIRED] Create a private backup directory
mkdir -p "$HOME/threatnex-backups"
chmod 700 "$HOME/threatnex-backups"
```

---

## 2. Backup Formats: Custom Format vs Plain SQL

| Format | Flag | Extension | Best For | Key Advantage |
| :--- | :---: | :---: | :--- | :--- |
| **Custom Format** *(Recommended)* | `-Fc` | `.dump` | Production/dev full backups & reliable restores | Compressed, checksum-friendly, supports `pg_restore --list`, selective table restore, and parallel jobs |
| **Plain SQL** | `-Fp` | `.sql` | Human inspection, quick schema diffs, small datasets | Readable text; restored with `psql` |

---

## 3. Taking Backups (`[REQUIRES LIVE POSTGRESQL]`)

### 3A. Custom-Format Backup (`pg_dump -Fc` — Recommended)
```bash
# [REQUIRES LIVE POSTGRESQL]
BACKUP_FILE="$HOME/threatnex-backups/threatnex_dev_$(date -u +%Y%m%dT%H%M%SZ).dump"

pg_dump \
  --format=custom \
  --no-owner \
  --no-privileges \
  --host=127.0.0.1 \
  --port=5432 \
  --username=threatnex_app \
  --dbname=threatnex_dev \
  --file="$BACKUP_FILE"

chmod 600 "$BACKUP_FILE"
sha256sum "$BACKUP_FILE" > "$BACKUP_FILE.sha256"
chmod 600 "$BACKUP_FILE.sha256"
```

### 3B. Plain SQL Backup (`pg_dump -Fp`)
```bash
# [REQUIRES LIVE POSTGRESQL]
SQL_BACKUP="$HOME/threatnex-backups/threatnex_dev_$(date -u +%Y%m%dT%H%M%SZ).sql"

pg_dump \
  --format=plain \
  --no-owner \
  --no-privileges \
  --host=127.0.0.1 \
  --port=5432 \
  --username=threatnex_app \
  --dbname=threatnex_dev \
  --file="$SQL_BACKUP"

chmod 600 "$SQL_BACKUP"
sha256sum "$SQL_BACKUP" > "$SQL_BACKUP.sha256"
chmod 600 "$SQL_BACKUP.sha256"
```

### 3C. Schema-Only Backup (Quick Migration Check)
```bash
# [REQUIRES LIVE POSTGRESQL]
pg_dump --schema-only --no-owner --no-privileges \
  --host=127.0.0.1 --port=5432 --username=threatnex_app --dbname=threatnex_dev \
  --file="$HOME/threatnex-backups/threatnex_schema_$(date -u +%Y%m%dT%H%M%SZ).sql"
```

---

## 4. Backup Verification (Before Relying on Any Backup)

```bash
# [NO DB REQUIRED FOR CHECKSUM] Verify file has not been altered or corrupted
sha256sum --check "$BACKUP_FILE.sha256"

# [CLIENT TOOL REQUIRED — NO DB CONNECTION] List archive table of contents (custom format)
pg_restore --list "$BACKUP_FILE" | head -n 40
```

Confirm expected M02 objects appear in the archive list:
- `alembic_version`
- `organizations` (table, PK, `uq_organizations_slug`, `ck_organizations_name_not_blank`, `ck_organizations_slug_normalized`, `ix_organizations_is_active`)
- `users` (table, PK, `uq_users_email`, `fk_users_organization_id_organizations`, `ck_users_email_normalized`, `ix_users_organization_id`, `ix_users_is_active`)

---

## 5. Restoring Backups to an Isolated Target (`[REQUIRES LIVE POSTGRESQL]`)

> **Always restore into a fresh disposable database first** (never directly overwrite your only working database!).

### 5A. Restore Custom-Format Backup (`pg_restore`)
```bash
# [REQUIRES LIVE POSTGRESQL — RUN ONLY AGAINST A DISPOSABLE RESTORE DB]
sudo -u postgres psql -c "CREATE DATABASE threatnex_restore_check OWNER threatnex_test ENCODING 'UTF8';"

pg_restore \
  --no-owner \
  --no-privileges \
  --exit-on-error \
  --host=127.0.0.1 \
  --port=5432 \
  --username=threatnex_test \
  --dbname=threatnex_restore_check \
  "$BACKUP_FILE"
```
*(Avoid `--clean` / `--if-exists` unless you are 100% certain the target database is disposable and verified.)*

### 5B. Restore Plain SQL Backup (`psql`)
```bash
# [REQUIRES LIVE POSTGRESQL — RUN ONLY AGAINST A DISPOSABLE RESTORE DB]
psql \
  --set ON_ERROR_STOP=on \
  --single-transaction \
  --host=127.0.0.1 \
  --port=5432 \
  --username=threatnex_test \
  --dbname=threatnex_restore_check \
  --file="$SQL_BACKUP"
```

---

## 6. Post-Restore Verification Checklist (`[REQUIRES LIVE POSTGRESQL]`)

```bash
# 1. Verify tables & Alembic revision
psql --host=127.0.0.1 --port=5432 --username=threatnex_test --dbname=threatnex_restore_check -c "\dt"
psql --host=127.0.0.1 --port=5432 --username=threatnex_test --dbname=threatnex_restore_check -c "SELECT version_num FROM alembic_version;"

# 2. Verify row counts match source snapshot
psql --host=127.0.0.1 --port=5432 --username=threatnex_test --dbname=threatnex_restore_check -c "SELECT 'organizations' AS tbl, count(*) FROM organizations UNION ALL SELECT 'users', count(*) FROM users;"

# 3. Verify Alembic sees the database at expected HEAD (do NOT echo credentials)
cd ~/threatnex/backend
DATABASE_URL="postgresql+psycopg://threatnex_test:<PASSWORD>@127.0.0.1:5432/threatnex_restore_check" uv run --locked alembic current

# 4. Drop the disposable verification DB only after inspection
# sudo -u postgres psql -c "DROP DATABASE threatnex_restore_check;"
```

Also verify application readiness against the restored database: `GET /api/v1/health/ready` must return HTTP `200`, `status: "ready"`, and `database.status: "connected"`.

---

## 7. Security of Backup Files

1. **Permissions:** Always keep backup directories `700` and backup/checksum files `600` (owner-readable only).
2. **Never commit to Git:** `.gitignore` blocks `*.sql`, `*.dump`, `*.db`, `*.sqlite*`, and `.env*` — still verify with `git status` before committing.
3. **Encryption at rest:** For backups containing real analyst data, investigations, or PII (Phase 1 M03+ onward), encrypt archives with `gpg --symmetric --cipher-algo AES256` or age before storing off-device.
4. **No secrets in filenames or logs:** Do not include passwords or connection URIs in filenames, scripts, or logs.
5. **Credential hygiene:** Keep `pg_dump` / `pg_restore` passwords in `~/.pgpass` (mode `600`), never hardcoded in shell scripts.

---

## 8. Recovery Limitations & Operational Precautions

- **Logical vs Physical Backups:** `pg_dump` creates *logical* backups (point-in-time consistent per transaction, **no** WAL/PITR replay between backups).
- **Schema vs Role Globals:** `--no-owner --no-privileges` makes backups portable across local/cloud roles, so database roles and RLS grants (M03/M04/M09) must be re-applied cleanly by migrations/bootstrap scripts.
- **Neon Branching Note (Optional Testing Environment Only):** On Neon free tier, creating a branch before risky migrations provides an instant copy-on-write snapshot without overwriting `production`. Always still verify restore compatibility with standard `pg_dump` / `pg_restore` before production use.
- **Untested Status Disclaimer:** No backup or restore command in this guide has been executed yet because native PostgreSQL is not installed on the current host and the Neon `m02-test` endpoint is blocked by local DNS (`REFUSED`).
