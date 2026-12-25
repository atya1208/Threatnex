# THREATNEX Scheduler Runbook (Distro-Agnostic, ₹0 Self-Hosted)

This runbook covers operating the THREATNEX zero-infra CLI scheduler (`app.cli.scheduler`) safely on any Linux distribution without Redis, Celery, Docker, or paid cloud queues.

---

## 1. Security & Architecture Guarantees
- **Non-root execution:** Runs as dedicated `threatnex:threatnex` service account.
- **Zero committed secrets:** Credentials live solely in `/etc/threatnex/backend.env` (`chmod 0600`, owned by `threatnex:threatnex`), never inside unit files or Git.
- **RLS-safe multi-tenancy:** Iterates organizations with explicit `set_tenant_context(db, org_id)` and `clear_tenant_context(db)` between orgs; `FORCE ROW LEVEL SECURITY` stays enabled.
- **Overlap protection:** Acquires PostgreSQL `pg_try_advisory_lock(420134001)` at startup; overlapping triggers log `scheduler.skipped_locked` and exit `0` cleanly.
- **Failure isolation & bounded backoff:** One failing source increments `consecutive_failures`, sets `next_retry_at = now + min((2^n) * 5 min, 24 h)`, logs redacted errors via `sanitize_error()`, emits `source.poll_failed` in `audit_logs`, and continues polling remaining sources.

---

## 2. Primary Setup — `systemd` Linux
Applies to Ubuntu, Debian, Fedora, RHEL/Rocky/Alma, openSUSE, and Arch Linux.

### Create Least-Privilege Account & Environment File
```bash
# Portable system user/group creation
sudo groupadd --system threatnex 2>/dev/null || true
sudo useradd --system --gid threatnex --home-dir /opt/threatnex --shell /usr/sbin/nologin threatnex 2>/dev/null || true

# Secure runtime env file (never commit)
sudo install -d -m 0750 -o threatnex -g threatnex /etc/threatnex
sudo touch /etc/threatnex/backend.env
sudo chown threatnex:threatnex /etc/threatnex/backend.env
sudo chmod 0600 /etc/threatnex/backend.env
```

### Install & Enable Units
Unit templates live in `deploy/systemd/threatnex-scheduler.service` and `deploy/systemd/threatnex-scheduler.timer`. They contain zero distro-specific package manager calls and enforce `NoNewPrivileges=true`, `ProtectSystem=strict`, `ProtectHome=true`, `PrivateTmp=true`, `MemoryMax=512M`, and `Persistent=true`.

```bash
sudo install -m 0644 deploy/systemd/threatnex-scheduler.service /etc/systemd/system/
sudo install -m 0644 deploy/systemd/threatnex-scheduler.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now threatnex-scheduler.timer
```

### Verify & Inspect
```bash
systemctl list-timers threatnex-scheduler.timer
sudo -u threatnex env $(grep -v '^#' /etc/threatnex/backend.env | xargs) \
  /usr/local/bin/uv run --locked python -m app.cli.scheduler --task all --dry-run
journalctl -u threatnex-scheduler.service -n 50 --no-pager
```

---

## 3. MAC Security Notes (SELinux & AppArmor)

### SELinux-Enforcing Distros (RHEL, Fedora, Rocky, Alma)
If `/opt/threatnex` or `/etc/threatnex/backend.env` are placed in custom locations, restore labels so `systemd` and `uv` can execute cleanly:
```bash
sudo restorecon -Rv /opt/threatnex /etc/threatnex
# If custom venv binaries are blocked from execution:
sudo semanage fcontext -a -t bin_t "/opt/threatnex/backend/.venv/bin(/.*)?"
sudo restorecon -Rv /opt/threatnex/backend/.venv/bin
```

### AppArmor Distros (Ubuntu, Debian, openSUSE)
- `ProtectSystem=strict` mounts most of the filesystem read-only for the unit.
- If a custom AppArmor profile restricts runtime writes, add explicit `ReadWritePaths=` only for needed scratch/log directories — never grant write access to `/etc/threatnex`.

---

## 4. Fallback — Non-`systemd` Hosts (Alpine/OpenRC, WSL without init, minimal containers)
Use `cron` + `flock` to mirror single-instance locking locally (PostgreSQL `pg_try_advisory_lock` still prevents cross-host/manual overlap):

```cron
5 * * * * flock -n /run/lock/threatnex-scheduler.lock sh -c 'set -a && . /etc/threatnex/backend.env && set +a && cd /opt/threatnex/backend && /usr/local/bin/uv run --locked python -m app.cli.scheduler --task all --max-items 25' >> /var/log/threatnex-scheduler.log 2>&1
```

---

## 5. Recovery & Backoff Reset
1. Inspect affected sources in **Sources** (`Backing off` badge, `consecutive_failures`, `next_retry_at`) or call `GET /api/v1/sources/scheduler-health`.
2. After the upstream feed recovers, the scheduler automatically resets `consecutive_failures = 0` and `next_retry_at = NULL` on the next successful poll once `next_retry_at` passes.
3. For an immediate operator-approved reset (non-production or verified upstream recovery):
   ```sql
   UPDATE intelligence_sources
   SET consecutive_failures = 0, next_retry_at = NULL
   WHERE id = '<source-uuid>';
   ```
4. Confirm zero raw API keys, passwords, or database URLs exist in `deploy/systemd/` or Git history.
