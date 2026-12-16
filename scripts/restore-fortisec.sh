#!/usr/bin/env bash
#
# FortiSec — restore drill script (Phase 7)
#
# Rehearse on a SCRATCH VPS or VM before pilot starts. Time the run;
# document the runbook. If it takes >30 min, simplify.
#
# Usage:
#   ./restore-fortisec.sh /path/to/fortisec-20260513T020000Z.sql.gpg
#
# Required env (or /etc/fortisec-backup.env):
#   PGHOST, PGPORT, PGUSER, PGPASSWORD, PGDATABASE
#   GPG_PASSPHRASE_FILE
#
# IMPORTANT: this WILL drop and recreate $PGDATABASE on the target host.
# Run only against a database you have authorisation to destroy.

set -euo pipefail

if [[ $# -lt 1 ]]; then
    echo "usage: $0 <backup-file.sql.gpg>" >&2
    exit 64
fi
BACKUP="$1"

ENV_FILE="${ENV_FILE:-/etc/fortisec-backup.env}"
if [[ -f "$ENV_FILE" ]]; then
    # shellcheck disable=SC1090
    source "$ENV_FILE"
fi

: "${PGHOST:=127.0.0.1}"
: "${PGPORT:=5432}"
: "${PGUSER:?PGUSER required}"
: "${PGDATABASE:?PGDATABASE required}"
: "${GPG_PASSPHRASE_FILE:?GPG_PASSPHRASE_FILE required}"

echo "[$(date -u +%FT%TZ)] Restore drill starting"
echo "  backup:   $BACKUP"
echo "  target:   $PGHOST:$PGPORT/$PGDATABASE"
echo
read -rp "DROP database $PGDATABASE and restore? type YES to continue: " ACK
[[ "$ACK" == "YES" ]] || { echo "Aborted."; exit 1; }

START_TS="$(date +%s)"

# Decrypt to a temp file (pg_restore needs seekable input for parallel restore)
TMP="$(mktemp -t fortisec-restore-XXXXXX.dump)"
trap 'rm -f "$TMP"' EXIT

gpg --batch --quiet --passphrase-file "$GPG_PASSPHRASE_FILE" \
    --decrypt --output "$TMP" "$BACKUP"

export PGPASSWORD="${PGPASSWORD:-}"
psql --host="$PGHOST" --port="$PGPORT" --username="$PGUSER" --dbname=postgres -q -c \
    "DROP DATABASE IF EXISTS $PGDATABASE;"
psql --host="$PGHOST" --port="$PGPORT" --username="$PGUSER" --dbname=postgres -q -c \
    "CREATE DATABASE $PGDATABASE;"

pg_restore \
    --host="$PGHOST" --port="$PGPORT" --username="$PGUSER" \
    --dbname="$PGDATABASE" \
    --no-owner --no-privileges \
    --jobs="$(nproc 2>/dev/null || echo 2)" \
    "$TMP"

ELAPSED=$(( $(date +%s) - START_TS ))
echo
echo "[$(date -u +%FT%TZ)] Restore complete in ${ELAPSED}s"
echo "Record this time in docs/operator-runbook.md §Restore Drill Log."
