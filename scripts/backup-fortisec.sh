#!/usr/bin/env bash
#
# FortiSec — daily backup script (Phase 7)
#
# Installed on the production VPS, run nightly via cron:
#   0 2 * * *  /opt/fortisec/scripts/backup-fortisec.sh >> /var/log/fortisec-backup.log 2>&1
#
# What it does:
#   1. pg_dump of the FortiSec Postgres database
#   2. GPG-encrypts the dump with a symmetric passphrase
#   3. Writes to $BACKUP_DIR with retention pruning
#   4. (Optional) rclones to an off-host destination
#
# Why GPG and not pg_dump --encrypt: pg_dump has no native encryption;
# GPG symmetric (-c) is portable and offline-restorable with only a
# passphrase, no key infrastructure.
#
# Required env (set in /etc/fortisec-backup.env, loaded below):
#   PGHOST, PGPORT, PGUSER, PGPASSWORD, PGDATABASE
#   BACKUP_DIR              — where encrypted backups land
#   GPG_PASSPHRASE_FILE     — file with the symmetric passphrase
#                              (chmod 600, owned by root)
#   RETENTION_DAYS          — purge older encrypted backups (default 14)
#   RCLONE_REMOTE           — optional, e.g. b2:fortisec-backups
#
# Restore drill: see docs/operator-runbook.md §Restore.

set -euo pipefail

ENV_FILE="${ENV_FILE:-/etc/fortisec-backup.env}"
if [[ -f "$ENV_FILE" ]]; then
    # shellcheck disable=SC1090
    source "$ENV_FILE"
fi

: "${PGHOST:=127.0.0.1}"
: "${PGPORT:=5432}"
: "${PGUSER:?PGUSER required}"
: "${PGDATABASE:?PGDATABASE required}"
: "${BACKUP_DIR:?BACKUP_DIR required}"
: "${GPG_PASSPHRASE_FILE:?GPG_PASSPHRASE_FILE required}"
: "${RETENTION_DAYS:=14}"

mkdir -p "$BACKUP_DIR"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
DUMP_FILE="$BACKUP_DIR/fortisec-${STAMP}.sql.gpg"

echo "[$(date -u +%FT%TZ)] Starting backup → $DUMP_FILE"

PGPASSWORD="${PGPASSWORD:-}" pg_dump \
    --host="$PGHOST" \
    --port="$PGPORT" \
    --username="$PGUSER" \
    --dbname="$PGDATABASE" \
    --format=custom \
    --no-owner \
    --no-privileges \
    | gpg --batch --yes --quiet \
          --passphrase-file "$GPG_PASSPHRASE_FILE" \
          --symmetric --cipher-algo AES256 \
          --output "$DUMP_FILE"

SIZE="$(du -h "$DUMP_FILE" | cut -f1)"
echo "[$(date -u +%FT%TZ)] Backup written: $DUMP_FILE ($SIZE)"

# Retention prune — only encrypted files matching our prefix, never wildcards
find "$BACKUP_DIR" -maxdepth 1 -name 'fortisec-*.sql.gpg' -mtime "+${RETENTION_DAYS}" -print -delete \
    | sed 's/^/[prune] /' || true

# Optional off-host sync (the WHOLE POINT — VPS provider loss must not = data loss)
if [[ -n "${RCLONE_REMOTE:-}" ]]; then
    echo "[$(date -u +%FT%TZ)] Syncing to $RCLONE_REMOTE"
    rclone copy "$DUMP_FILE" "$RCLONE_REMOTE/" --quiet
    echo "[$(date -u +%FT%TZ)] Off-host sync OK"
fi

echo "[$(date -u +%FT%TZ)] Backup complete"
