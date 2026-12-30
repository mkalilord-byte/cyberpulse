#!/usr/bin/env bash
set -Eeuo pipefail

# CyberPulse safe update/deploy helper for Kali Linux (Docker Compose).
# - Fast-forward only; never resets or force-updates the local branch.
# - Refuses to update when tracked files have local modifications.
# - Preserves .env and verifies its checksum before/after the update.
# - Creates a database backup before applying new application code.
# - Does not automatically downgrade migrations or roll back the database.

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

BRANCH="${CYBERPULSE_BRANCH:-main}"
API_READY_URL="${CYBERPULSE_API_READY_URL:-http://127.0.0.1:18000/api/health}"
WEB_URL="${CYBERPULSE_WEB_URL:-http://127.0.0.1:18080/}"
WAIT_SECONDS="${CYBERPULSE_READY_TIMEOUT:-300}"

log()  { printf '[CyberPulse] %s\n' "$*"; }
fail() { printf '[CyberPulse] ERROR: %s\n' "$*" >&2; exit 1; }

command -v git >/dev/null 2>&1 || fail "git is required."
command -v docker >/dev/null 2>&1 || fail "Docker is required."
command -v curl >/dev/null 2>&1 || fail "curl is required."
command -v sha256sum >/dev/null 2>&1 || fail "sha256sum is required."
docker compose version >/dev/null 2>&1 || fail "Docker Compose v2 is required."

git rev-parse --is-inside-work-tree >/dev/null 2>&1 || fail "Run this script from a CyberPulse Git checkout."
[[ -f .env ]] || fail "Missing .env. Restore/configure the local environment file before updating."
[[ "$(git branch --show-current)" == "$BRANCH" ]] || fail "Current branch is '$(git branch --show-current)', expected '$BRANCH'. Switch deliberately to the deployment branch before running."

# Lock against concurrent invocations.
command -v flock >/dev/null 2>&1 || fail "flock (util-linux) is required."
exec 9>/tmp/cyberpulse-update.lock
flock -n 9 || fail "Another CyberPulse update appears to be running."

# Never overwrite tracked local work.
if ! git diff --quiet || ! git diff --cached --quiet; then
  fail "Tracked local changes exist. Commit or safely save them before updating; nothing was changed."
fi

ENV_BEFORE="$(sha256sum .env | awk '{print $1}')"
chmod 600 .env

log "Checking local deployment configuration..."
bash ops/preflight.sh

git remote get-url origin >/dev/null 2>&1 || fail "Git remote 'origin' is not configured."
log "Fetching origin/$BRANCH..."
git fetch --prune origin "$BRANCH"

LOCAL_SHA="$(git rev-parse HEAD)"
REMOTE_SHA="$(git rev-parse "origin/$BRANCH")"

if [[ "$LOCAL_SHA" == "$REMOTE_SHA" ]]; then
  log "Repository already up to date ($LOCAL_SHA). Continuing deployment validation."
else
  if ! git merge-base --is-ancestor HEAD "origin/$BRANCH"; then
    fail "Local branch and origin/$BRANCH have diverged. No automatic reset/rebase is performed."
  fi

  log "Fast-forwarding to $REMOTE_SHA..."
  git merge --ff-only "origin/$BRANCH"
fi

# Start only PostgreSQL, if necessary, so an existing named volume can be
# backed up even when the application stack was previously stopped.
log "Ensuring PostgreSQL is available for a pre-update backup..."
docker compose up -d db
db_elapsed=0
until docker compose exec -T db sh -lc 'pg_isready -U "$POSTGRES_USER" -d "$POSTGRES_DB"' >/dev/null 2>&1; do
  if (( db_elapsed >= 120 )); then
    docker compose logs --tail=100 db
    fail "PostgreSQL did not become ready; refusing to update application code without a backup."
  fi
  sleep 5
  db_elapsed=$((db_elapsed + 5))
done

log "Creating a verified PostgreSQL backup before updating..."
bash ops/backup.sh

log "Fast-forwarding to $REMOTE_SHA..."
git merge --ff-only "origin/$BRANCH"

ENV_AFTER="$(sha256sum .env | awk '{print $1}')"
[[ "$ENV_BEFORE" == "$ENV_AFTER" ]] || fail ".env checksum changed unexpectedly. Stop here and inspect the local configuration before starting services."

log "Running post-update preflight and Compose validation..."
bash ops/preflight.sh
docker compose config -q

log "Building and starting CyberPulse services..."
docker compose up -d --build

log "Waiting up to ${WAIT_SECONDS}s for API readiness..."
elapsed=0
until curl --silent --show-error --fail --max-time 5 "$API_READY_URL" >/dev/null 2>&1; do
  if (( elapsed >= WAIT_SECONDS )); then
    log "API readiness did not succeed within ${WAIT_SECONDS}s."
    docker compose ps
    docker compose logs --tail=100 api db collector web
    fail "Deployment validation failed. No automatic rollback or database downgrade was attempted."
  fi
  sleep 5
  elapsed=$((elapsed + 5))
done

log "Checking dashboard HTTP response..."
if ! curl --silent --show-error --fail --max-time 10 "$WEB_URL" >/dev/null; then
  docker compose ps
  docker compose logs --tail=100 web api
  fail "Dashboard check failed. Review logs; no automatic rollback was attempted."
fi

log "Checking collector runtime endpoint..."
if ! curl --silent --show-error --fail --max-time 10 "http://127.0.0.1:18000/api/health/collector-runtime" >/dev/null; then
  log "WARNING: collector runtime endpoint did not return success yet; inspect collector health/logs."
fi

ENV_FINAL="$(sha256sum .env | awk '{print $1}')"
[[ "$ENV_BEFORE" == "$ENV_FINAL" ]] || fail ".env checksum changed during deployment. Inspect immediately."

log "Deployment checks completed."
log "Commit: $(git rev-parse --short HEAD)"
docker compose ps
log "API readiness: $API_READY_URL"
log "Dashboard: $WEB_URL"
log "Collector logs: docker compose logs --tail=100 collector"
log "The database backup, if created, is in the configured CYBERPULSE_BACKUP_DIR or ./backups."
