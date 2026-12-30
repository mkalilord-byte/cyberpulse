#!/usr/bin/env bash
set -Eeuo pipefail

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

if [[ $# -ne 1 ]]; then
  echo "Usage: bash ops/restore.sh <backup.sql.gz>" >&2
  exit 2
fi
BACKUP_FILE="$(realpath "$1")"
[[ -f "$BACKUP_FILE" ]] || { echo "ERROR: Backup file not found." >&2; exit 1; }
command -v docker >/dev/null 2>&1 || { echo "ERROR: Docker is required." >&2; exit 1; }
docker compose version >/dev/null 2>&1 || { echo "ERROR: Docker Compose v2 is required." >&2; exit 1; }
gzip -t "$BACKUP_FILE"

SQL_TMP="$(mktemp)"
cleanup() { rm -f "$SQL_TMP"; }
trap cleanup EXIT HUP INT TERM
gzip -dc "$BACKUP_FILE" > "$SQL_TMP"
grep -q -- '-- PostgreSQL database dump complete' "$SQL_TMP" || {
  echo "ERROR: Backup archive is missing the PostgreSQL completion marker." >&2
  exit 1
}

echo "WARNING: This operation replaces objects and data in the configured CyberPulse database."
echo "A safety backup of the current database will be created before the restore."
read -r -p "Type RESTORE to continue: " CONFIRM
[[ "$CONFIRM" == "RESTORE" ]] || { echo "Restore cancelled."; exit 0; }

bash "$ROOT_DIR/ops/backup.sh"
docker compose exec -T db sh -lc 'psql -v ON_ERROR_STOP=1 -1 -U "$POSTGRES_USER" -d "$POSTGRES_DB"' < "$SQL_TMP"
echo "Restore completed. Verify API and collector health before resuming normal operation."
