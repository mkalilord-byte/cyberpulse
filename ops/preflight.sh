#!/bin/sh
set -eu

fail() {
  printf 'ERROR: %s\n' "$1" >&2
  exit 1
}

get_env() {
  awk -F= -v key="$1" '$1 == key { sub(/^[^=]*=/, ""); value=$0 } END { print value }' .env
}

command -v docker >/dev/null 2>&1 || fail "Docker is not installed or not in PATH."
docker compose version >/dev/null 2>&1 || fail "Docker Compose v2 is required."
[ -f .env ] || fail "Missing .env. Copy .env.example to .env and configure secrets locally."

password=$(get_env POSTGRES_PASSWORD)
password_length=$(printf "%s" "$password" | wc -c | tr -d " ")
[ "$password_length" -ge 12 ] || fail "POSTGRES_PASSWORD is missing or shorter than 12 characters."
[ "$password" != "change-this-long-random-password" ] || fail "Replace the example/default PostgreSQL password before deployment."

database_url=$(get_env DATABASE_URL)
case "$database_url" in
  postgresql*) ;;
  *) fail "DATABASE_URL must use PostgreSQL." ;;
esac

rss_feeds=$(get_env RSS_FEEDS)
[ -n "$rss_feeds" ] || fail "RSS_FEEDS is empty."
kev_url=$(get_env CISA_KEV_URL)
case "$kev_url" in
  https://*|http://*) ;;
  *) fail "CISA_KEV_URL is missing or invalid." ;;
esac

interval=$(get_env COLLECTOR_INTERVAL_SECONDS)
[ -n "$interval" ] || interval=900
case "$interval" in
  *[!0-9]*) fail "COLLECTOR_INTERVAL_SECONDS must be an integer." ;;
esac
[ "$interval" -ge 300 ] || fail "COLLECTOR_INTERVAL_SECONDS must be at least 300 seconds."

batch_size=$(get_env IOC_SCORING_BATCH_SIZE)
[ -n "$batch_size" ] || batch_size=1000
case "$batch_size" in *[!0-9]*) fail "IOC_SCORING_BATCH_SIZE must be an integer." ;; esac
[ "$batch_size" -ge 100 ] || fail "IOC_SCORING_BATCH_SIZE must be at least 100."
[ "$batch_size" -le 5000 ] || fail "IOC_SCORING_BATCH_SIZE must not exceed 5000."

breaker_failures=$(get_env SOURCE_CIRCUIT_BREAKER_FAILURES)
[ -n "$breaker_failures" ] || breaker_failures=3
case "$breaker_failures" in *[!0-9]*) fail "SOURCE_CIRCUIT_BREAKER_FAILURES must be an integer." ;; esac
[ "$breaker_failures" -ge 1 ] || fail "SOURCE_CIRCUIT_BREAKER_FAILURES must be at least 1."
[ "$breaker_failures" -le 10 ] || fail "SOURCE_CIRCUIT_BREAKER_FAILURES must not exceed 10."

breaker_cooldown=$(get_env SOURCE_CIRCUIT_BREAKER_COOLDOWN_SECONDS)
[ -n "$breaker_cooldown" ] || breaker_cooldown=1800
case "$breaker_cooldown" in *[!0-9]*) fail "SOURCE_CIRCUIT_BREAKER_COOLDOWN_SECONDS must be an integer." ;; esac
[ "$breaker_cooldown" -le 86400 ] || fail "SOURCE_CIRCUIT_BREAKER_COOLDOWN_SECONDS must not exceed 86400."

alerts=$(get_env ALERTS_ENABLED)
[ -n "$alerts" ] || alerts=false
telegram=$(get_env ALERT_CHANNEL_TELEGRAM)
[ -n "$telegram" ] || telegram=true
email=$(get_env ALERT_CHANNEL_EMAIL)
[ -n "$email" ] || email=false

if [ "$alerts" = "true" ] && [ "$telegram" = "true" ]; then
  [ -n "$(get_env TELEGRAM_BOT_TOKEN)" ] || fail "Telegram alerts are enabled but TELEGRAM_BOT_TOKEN is empty."
  [ -n "$(get_env TELEGRAM_CHAT_ID)" ] || fail "Telegram alerts are enabled but TELEGRAM_CHAT_ID is empty."
fi

if [ "$alerts" = "true" ] && [ "$email" = "true" ]; then
  [ -n "$(get_env SMTP_HOST)" ] || fail "Email alerts are enabled but SMTP_HOST is empty."
  [ -n "$(get_env SMTP_FROM)" ] || fail "Email alerts are enabled but SMTP_FROM is empty."
  [ -n "$(get_env ALERT_EMAIL_TO)" ] || fail "Email alerts are enabled but ALERT_EMAIL_TO is empty."
  if [ -n "$(get_env SMTP_USER)" ]; then
    [ -n "$(get_env SMTP_PASSWORD)" ] || fail "SMTP_USER is set but SMTP_PASSWORD is empty."
  fi
fi

mode=$(stat -c '%a' .env 2>/dev/null || echo 600)
if [ "$mode" -gt 600 ]; then
  printf 'WARNING: .env permissions are broader than 600; run chmod 600 .env.\n' >&2
fi

docker compose config -q || fail "Docker Compose configuration is invalid."
printf 'Preflight passed. No containers were started and no secrets were printed.\n'
