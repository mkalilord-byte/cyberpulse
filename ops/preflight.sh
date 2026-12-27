#!/bin/sh
set -eu

fail() { printf 'ERROR: %s\n' "$1" >&2; exit 1; }
command -v docker >/dev/null 2>&1 || fail "Docker is not installed or not in PATH."
docker compose version >/dev/null 2>&1 || fail "Docker Compose v2 is required."
[ -f .env ] || fail "Missing .env. Copy .env.example to .env and configure secrets locally."
grep -Eq '^POSTGRES_PASSWORD=.{12,}$' .env || fail "POSTGRES_PASSWORD is missing or shorter than 12 characters."
grep -Eq '^DATABASE_URL=postgresql' .env || fail "DATABASE_URL must use PostgreSQL."
grep -Eq '^RSS_FEEDS=.+$' .env || fail "RSS_FEEDS is empty."
grep -Eq '^CISA_KEV_URL=https?://' .env || fail "CISA_KEV_URL is missing or invalid."
if [ "$(stat -c '%a' .env 2>/dev/null || echo 600)" -gt 600 ]; then
  printf 'WARNING: .env permissions are broader than 600; run chmod 600 .env.\n' >&2
fi
docker compose config -q || fail "Docker Compose configuration is invalid."
printf 'Preflight passed. No containers were started and no secrets were printed.\n'
