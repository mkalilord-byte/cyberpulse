#!/bin/sh
set -eu

fail() { printf 'ERROR: %s\n' "$1" >&2; exit 1; }
command -v docker >/dev/null 2>&1 || fail "Docker is not installed or not in PATH."
docker compose version >/dev/null 2>&1 || fail "Docker Compose v2 is required."
[ -f .env ] || fail "Missing .env. Copy .env.example to .env and configure secrets locally."
grep -Eq '^POSTGRES_PASSWORD=.{12,}
grep -Eq '^DATABASE_URL=postgresql' .env || fail "DATABASE_URL must use PostgreSQL."
grep -Eq '^RSS_FEEDS=.+$' .env || fail "RSS_FEEDS is empty."
grep -Eq '^CISA_KEV_URL=https?://' .env || fail "CISA_KEV_URL is missing or invalid."
interval=$(sed -n 's/^COLLECTOR_INTERVAL_SECONDS=//p' .env | tail -n 1)
if [ -n "$interval" ]; then
  case "$interval" in *[!0-9]*) fail "COLLECTOR_INTERVAL_SECONDS must be an integer." ;; esac
  [ "$interval" -ge 300 ] || fail "COLLECTOR_INTERVAL_SECONDS must be at least 300 seconds."
fi
get_env() { sed -n "s/^$1=//p" .env | tail -n 1; }
alerts=$(get_env ALERTS_ENABLED); telegram=$(get_env ALERT_CHANNEL_TELEGRAM); email=$(get_env ALERT_CHANNEL_EMAIL)
[ -n "$telegram" ] || telegram=true
[ -n "$email" ] || email=false
if [ "$alerts" = "true" ] && [ "$telegram" = "true" ]; then
  grep -Eq '^TELEGRAM_BOT_TOKEN=.+
if [ "$(stat -c '%a' .env 2>/dev/null || echo 600)" -gt 600 ]; then
  printf 'WARNING: .env permissions are broader than 600; run chmod 600 .env.\n' >&2
fi
docker compose config -q || fail "Docker Compose configuration is invalid."
printf 'Preflight passed. No containers were started and no secrets were printed.\n'
 .env || fail "POSTGRES_PASSWORD is missing or shorter than 12 characters."
grep -Eq '^POSTGRES_PASSWORD=(change-this-long-random-password|changeme|password)
grep -Eq '^DATABASE_URL=postgresql' .env || fail "DATABASE_URL must use PostgreSQL."
grep -Eq '^RSS_FEEDS=.+$' .env || fail "RSS_FEEDS is empty."
grep -Eq '^CISA_KEV_URL=https?://' .env || fail "CISA_KEV_URL is missing or invalid."
if [ "$(stat -c '%a' .env 2>/dev/null || echo 600)" -gt 600 ]; then
  printf 'WARNING: .env permissions are broader than 600; run chmod 600 .env.\n' >&2
fi
docker compose config -q || fail "Docker Compose configuration is invalid."
printf 'Preflight passed. No containers were started and no secrets were printed.\n'
 .env && fail "Replace the example/default PostgreSQL password before deployment."
grep -Eq '^DATABASE_URL=postgresql' .env || fail "DATABASE_URL must use PostgreSQL."
grep -Eq '^RSS_FEEDS=.+$' .env || fail "RSS_FEEDS is empty."
grep -Eq '^CISA_KEV_URL=https?://' .env || fail "CISA_KEV_URL is missing or invalid."
if [ "$(stat -c '%a' .env 2>/dev/null || echo 600)" -gt 600 ]; then
  printf 'WARNING: .env permissions are broader than 600; run chmod 600 .env.\n' >&2
fi
docker compose config -q || fail "Docker Compose configuration is invalid."
printf 'Preflight passed. No containers were started and no secrets were printed.\n'
 .env || fail "Telegram alerts are enabled but TELEGRAM_BOT_TOKEN is empty."
  grep -Eq '^TELEGRAM_CHAT_ID=.+
if [ "$(stat -c '%a' .env 2>/dev/null || echo 600)" -gt 600 ]; then
  printf 'WARNING: .env permissions are broader than 600; run chmod 600 .env.\n' >&2
fi
docker compose config -q || fail "Docker Compose configuration is invalid."
printf 'Preflight passed. No containers were started and no secrets were printed.\n'
 .env || fail "POSTGRES_PASSWORD is missing or shorter than 12 characters."
grep -Eq '^POSTGRES_PASSWORD=(change-this-long-random-password|changeme|password)
grep -Eq '^DATABASE_URL=postgresql' .env || fail "DATABASE_URL must use PostgreSQL."
grep -Eq '^RSS_FEEDS=.+$' .env || fail "RSS_FEEDS is empty."
grep -Eq '^CISA_KEV_URL=https?://' .env || fail "CISA_KEV_URL is missing or invalid."
if [ "$(stat -c '%a' .env 2>/dev/null || echo 600)" -gt 600 ]; then
  printf 'WARNING: .env permissions are broader than 600; run chmod 600 .env.\n' >&2
fi
docker compose config -q || fail "Docker Compose configuration is invalid."
printf 'Preflight passed. No containers were started and no secrets were printed.\n'
 .env && fail "Replace the example/default PostgreSQL password before deployment."
grep -Eq '^DATABASE_URL=postgresql' .env || fail "DATABASE_URL must use PostgreSQL."
grep -Eq '^RSS_FEEDS=.+$' .env || fail "RSS_FEEDS is empty."
grep -Eq '^CISA_KEV_URL=https?://' .env || fail "CISA_KEV_URL is missing or invalid."
if [ "$(stat -c '%a' .env 2>/dev/null || echo 600)" -gt 600 ]; then
  printf 'WARNING: .env permissions are broader than 600; run chmod 600 .env.\n' >&2
fi
docker compose config -q || fail "Docker Compose configuration is invalid."
printf 'Preflight passed. No containers were started and no secrets were printed.\n'
 .env || fail "Telegram alerts are enabled but TELEGRAM_CHAT_ID is empty."
fi
if [ "$alerts" = "true" ] && [ "$email" = "true" ]; then
  grep -Eq '^SMTP_HOST=.+
if [ "$(stat -c '%a' .env 2>/dev/null || echo 600)" -gt 600 ]; then
  printf 'WARNING: .env permissions are broader than 600; run chmod 600 .env.\n' >&2
fi
docker compose config -q || fail "Docker Compose configuration is invalid."
printf 'Preflight passed. No containers were started and no secrets were printed.\n'
 .env || fail "POSTGRES_PASSWORD is missing or shorter than 12 characters."
grep -Eq '^POSTGRES_PASSWORD=(change-this-long-random-password|changeme|password)
grep -Eq '^DATABASE_URL=postgresql' .env || fail "DATABASE_URL must use PostgreSQL."
grep -Eq '^RSS_FEEDS=.+$' .env || fail "RSS_FEEDS is empty."
grep -Eq '^CISA_KEV_URL=https?://' .env || fail "CISA_KEV_URL is missing or invalid."
if [ "$(stat -c '%a' .env 2>/dev/null || echo 600)" -gt 600 ]; then
  printf 'WARNING: .env permissions are broader than 600; run chmod 600 .env.\n' >&2
fi
docker compose config -q || fail "Docker Compose configuration is invalid."
printf 'Preflight passed. No containers were started and no secrets were printed.\n'
 .env && fail "Replace the example/default PostgreSQL password before deployment."
grep -Eq '^DATABASE_URL=postgresql' .env || fail "DATABASE_URL must use PostgreSQL."
grep -Eq '^RSS_FEEDS=.+$' .env || fail "RSS_FEEDS is empty."
grep -Eq '^CISA_KEV_URL=https?://' .env || fail "CISA_KEV_URL is missing or invalid."
if [ "$(stat -c '%a' .env 2>/dev/null || echo 600)" -gt 600 ]; then
  printf 'WARNING: .env permissions are broader than 600; run chmod 600 .env.\n' >&2
fi
docker compose config -q || fail "Docker Compose configuration is invalid."
printf 'Preflight passed. No containers were started and no secrets were printed.\n'
 .env || fail "Email alerts are enabled but SMTP_HOST is empty."
  grep -Eq '^SMTP_FROM=.+
if [ "$(stat -c '%a' .env 2>/dev/null || echo 600)" -gt 600 ]; then
  printf 'WARNING: .env permissions are broader than 600; run chmod 600 .env.\n' >&2
fi
docker compose config -q || fail "Docker Compose configuration is invalid."
printf 'Preflight passed. No containers were started and no secrets were printed.\n'
 .env || fail "POSTGRES_PASSWORD is missing or shorter than 12 characters."
grep -Eq '^POSTGRES_PASSWORD=(change-this-long-random-password|changeme|password)
grep -Eq '^DATABASE_URL=postgresql' .env || fail "DATABASE_URL must use PostgreSQL."
grep -Eq '^RSS_FEEDS=.+$' .env || fail "RSS_FEEDS is empty."
grep -Eq '^CISA_KEV_URL=https?://' .env || fail "CISA_KEV_URL is missing or invalid."
if [ "$(stat -c '%a' .env 2>/dev/null || echo 600)" -gt 600 ]; then
  printf 'WARNING: .env permissions are broader than 600; run chmod 600 .env.\n' >&2
fi
docker compose config -q || fail "Docker Compose configuration is invalid."
printf 'Preflight passed. No containers were started and no secrets were printed.\n'
 .env && fail "Replace the example/default PostgreSQL password before deployment."
grep -Eq '^DATABASE_URL=postgresql' .env || fail "DATABASE_URL must use PostgreSQL."
grep -Eq '^RSS_FEEDS=.+$' .env || fail "RSS_FEEDS is empty."
grep -Eq '^CISA_KEV_URL=https?://' .env || fail "CISA_KEV_URL is missing or invalid."
if [ "$(stat -c '%a' .env 2>/dev/null || echo 600)" -gt 600 ]; then
  printf 'WARNING: .env permissions are broader than 600; run chmod 600 .env.\n' >&2
fi
docker compose config -q || fail "Docker Compose configuration is invalid."
printf 'Preflight passed. No containers were started and no secrets were printed.\n'
 .env || fail "Email alerts are enabled but SMTP_FROM is empty."
  grep -Eq '^ALERT_EMAIL_TO=.+
if [ "$(stat -c '%a' .env 2>/dev/null || echo 600)" -gt 600 ]; then
  printf 'WARNING: .env permissions are broader than 600; run chmod 600 .env.\n' >&2
fi
docker compose config -q || fail "Docker Compose configuration is invalid."
printf 'Preflight passed. No containers were started and no secrets were printed.\n'
 .env || fail "POSTGRES_PASSWORD is missing or shorter than 12 characters."
grep -Eq '^POSTGRES_PASSWORD=(change-this-long-random-password|changeme|password)
grep -Eq '^DATABASE_URL=postgresql' .env || fail "DATABASE_URL must use PostgreSQL."
grep -Eq '^RSS_FEEDS=.+$' .env || fail "RSS_FEEDS is empty."
grep -Eq '^CISA_KEV_URL=https?://' .env || fail "CISA_KEV_URL is missing or invalid."
if [ "$(stat -c '%a' .env 2>/dev/null || echo 600)" -gt 600 ]; then
  printf 'WARNING: .env permissions are broader than 600; run chmod 600 .env.\n' >&2
fi
docker compose config -q || fail "Docker Compose configuration is invalid."
printf 'Preflight passed. No containers were started and no secrets were printed.\n'
 .env && fail "Replace the example/default PostgreSQL password before deployment."
grep -Eq '^DATABASE_URL=postgresql' .env || fail "DATABASE_URL must use PostgreSQL."
grep -Eq '^RSS_FEEDS=.+$' .env || fail "RSS_FEEDS is empty."
grep -Eq '^CISA_KEV_URL=https?://' .env || fail "CISA_KEV_URL is missing or invalid."
if [ "$(stat -c '%a' .env 2>/dev/null || echo 600)" -gt 600 ]; then
  printf 'WARNING: .env permissions are broader than 600; run chmod 600 .env.\n' >&2
fi
docker compose config -q || fail "Docker Compose configuration is invalid."
printf 'Preflight passed. No containers were started and no secrets were printed.\n'
 .env || fail "Email alerts are enabled but ALERT_EMAIL_TO is empty."
  if [ -n "$(get_env SMTP_USER)" ]; then grep -Eq '^SMTP_PASSWORD=.+
if [ "$(stat -c '%a' .env 2>/dev/null || echo 600)" -gt 600 ]; then
  printf 'WARNING: .env permissions are broader than 600; run chmod 600 .env.\n' >&2
fi
docker compose config -q || fail "Docker Compose configuration is invalid."
printf 'Preflight passed. No containers were started and no secrets were printed.\n'
 .env || fail "POSTGRES_PASSWORD is missing or shorter than 12 characters."
grep -Eq '^POSTGRES_PASSWORD=(change-this-long-random-password|changeme|password)
grep -Eq '^DATABASE_URL=postgresql' .env || fail "DATABASE_URL must use PostgreSQL."
grep -Eq '^RSS_FEEDS=.+$' .env || fail "RSS_FEEDS is empty."
grep -Eq '^CISA_KEV_URL=https?://' .env || fail "CISA_KEV_URL is missing or invalid."
if [ "$(stat -c '%a' .env 2>/dev/null || echo 600)" -gt 600 ]; then
  printf 'WARNING: .env permissions are broader than 600; run chmod 600 .env.\n' >&2
fi
docker compose config -q || fail "Docker Compose configuration is invalid."
printf 'Preflight passed. No containers were started and no secrets were printed.\n'
 .env && fail "Replace the example/default PostgreSQL password before deployment."
grep -Eq '^DATABASE_URL=postgresql' .env || fail "DATABASE_URL must use PostgreSQL."
grep -Eq '^RSS_FEEDS=.+$' .env || fail "RSS_FEEDS is empty."
grep -Eq '^CISA_KEV_URL=https?://' .env || fail "CISA_KEV_URL is missing or invalid."
if [ "$(stat -c '%a' .env 2>/dev/null || echo 600)" -gt 600 ]; then
  printf 'WARNING: .env permissions are broader than 600; run chmod 600 .env.\n' >&2
fi
docker compose config -q || fail "Docker Compose configuration is invalid."
printf 'Preflight passed. No containers were started and no secrets were printed.\n'
 .env || fail "SMTP_USER is set but SMTP_PASSWORD is empty."; fi
fi
if [ "$(stat -c '%a' .env 2>/dev/null || echo 600)" -gt 600 ]; then
  printf 'WARNING: .env permissions are broader than 600; run chmod 600 .env.\n' >&2
fi
docker compose config -q || fail "Docker Compose configuration is invalid."
printf 'Preflight passed. No containers were started and no secrets were printed.\n'
 .env || fail "POSTGRES_PASSWORD is missing or shorter than 12 characters."
grep -Eq '^POSTGRES_PASSWORD=(change-this-long-random-password|changeme|password)
grep -Eq '^DATABASE_URL=postgresql' .env || fail "DATABASE_URL must use PostgreSQL."
grep -Eq '^RSS_FEEDS=.+$' .env || fail "RSS_FEEDS is empty."
grep -Eq '^CISA_KEV_URL=https?://' .env || fail "CISA_KEV_URL is missing or invalid."
if [ "$(stat -c '%a' .env 2>/dev/null || echo 600)" -gt 600 ]; then
  printf 'WARNING: .env permissions are broader than 600; run chmod 600 .env.\n' >&2
fi
docker compose config -q || fail "Docker Compose configuration is invalid."
printf 'Preflight passed. No containers were started and no secrets were printed.\n'
 .env && fail "Replace the example/default PostgreSQL password before deployment."
grep -Eq '^DATABASE_URL=postgresql' .env || fail "DATABASE_URL must use PostgreSQL."
grep -Eq '^RSS_FEEDS=.+$' .env || fail "RSS_FEEDS is empty."
grep -Eq '^CISA_KEV_URL=https?://' .env || fail "CISA_KEV_URL is missing or invalid."
if [ "$(stat -c '%a' .env 2>/dev/null || echo 600)" -gt 600 ]; then
  printf 'WARNING: .env permissions are broader than 600; run chmod 600 .env.\n' >&2
fi
docker compose config -q || fail "Docker Compose configuration is invalid."
printf 'Preflight passed. No containers were started and no secrets were printed.\n'
