#!/bin/sh
set -eu

ROOT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT_DIR"

command -v docker >/dev/null 2>&1 || { echo "ERROR: Docker is required." >&2; exit 1; }
docker compose version >/dev/null 2>&1 || { echo "ERROR: Docker Compose v2 is required." >&2; exit 1; }

BACKUP_DIR=${CYBERPULSE_BACKUP_DIR:-"$ROOT_DIR/backups"}
umask 077
mkdir -p "$BACKUP_DIR"
chmod 700 "$BACKUP_DIR"

STAMP=$(date -u +%Y%m%dT%H%M%SZ)
SQL_TMP=$(mktemp "$BACKUP_DIR/.cyberpulse-backup.XXXXXX")
GZIP_TMP=$(mktemp "$BACKUP_DIR/.cyberpulse-archive.XXXXXX")
OUTPUT="$BACKUP_DIR/cyberpulse-$STAMP-$$.sql.gz"
cleanup() {
  rm -f "$SQL_TMP" "$GZIP_TMP"
}
trap cleanup EXIT HUP INT TERM

docker compose exec -T db sh -lc 'pg_dump --clean --if-exists --no-owner --no-acl -U "$POSTGRES_USER" -d "$POSTGRES_DB"' > "$SQL_TMP"
grep -q -- '-- PostgreSQL database dump complete' "$SQL_TMP" || {
  echo "ERROR: PostgreSQL dump did not contain its completion marker." >&2
  exit 1
}
gzip -c "$SQL_TMP" > "$GZIP_TMP"
gzip -t "$GZIP_TMP"
mv "$GZIP_TMP" "$OUTPUT"
chmod 600 "$OUTPUT"
printf 'Backup created and gzip-verified: %s\n' "$OUTPUT"
