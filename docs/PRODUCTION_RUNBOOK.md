# CyberPulse Production Operations Runbook

## Deployment gates
1. Keep the repository branch protected and deploy only a reviewed commit from `main`.
2. Run `sh ops/preflight.sh` from the project directory. It validates Docker Compose, required local configuration and secret-file permissions without printing secret values or starting services.
3. Store `.env` outside version control; set `chmod 600 .env`. Use a unique, high-entropy PostgreSQL password and rotate Telegram/webhook credentials if exposed.
4. Review `docker compose config -q`, then build and start with `docker compose up -d --build`.
5. Do not expose PostgreSQL directly to the internet. The default compose bindings for API and web are loopback-only; put a TLS reverse proxy/WAF in front only when intentionally publishing the portal. The proxy must overwrite `X-Forwarded-Proto` with the original client scheme; the bundled Nginx preserves that trusted value for absolute TAXII discovery URLs.

## Health and monitoring
- `GET /api/health/live`: process liveness, independent of PostgreSQL.
- `GET /api/health/ready`: database connectivity and Alembic schema readiness; HTTP 503 means do not route traffic.
- `GET /api/health/collector-runtime`: collector heartbeat, cycle state and failure counters.
- `GET /api/health/collectors`: source-level latest run state.
- `GET /api/health/diagnostics`: safe inventory and last completed collector cycle.
- `GET /api/health/metrics`: low-cardinality Prometheus gauges. Scrape only from a trusted monitoring network if the instance is public.

Alert on readiness failures, stale collector heartbeats, repeated source failures, rising consecutive cycle failures, database volume pressure and missing daily backups. A successful API health check does not prove that every external source is reachable.

## Backup and restore
- Take a PostgreSQL custom-format backup before upgrades: `mkdir -p backups && chmod 700 backups && docker compose exec -T db sh -c 'pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Fc' > backups/cyberpulse-$(date -u +%Y%m%dT%H%M%SZ).dump`.
- Encrypt backups at rest, restrict access, and copy them off-host. Verify backups by restoring to a separate disposable PostgreSQL instance; never test restore over the live database.
- For a recovery, stop API and collector writers, restore into a clean database, validate Alembic version and row counts, then start API and collector. Record the recovery point and any ingestion gap.

## Kali update script

From the repository root on the Kali host, run:

```bash
bash ops/update-kali.sh
```

The script fetches the configured deployment branch (default: `main`), refuses to overwrite tracked local changes, fast-forwards only, preserves and checksum-verifies the untracked local `.env`, creates a PostgreSQL backup when the database is running, rebuilds/restarts the Compose stack and checks API readiness and dashboard availability. It never uses `git reset --hard`, never performs an automatic database downgrade and does not claim success if readiness checks fail.

Optional environment overrides: `CYBERPULSE_BRANCH`, `CYBERPULSE_API_READY_URL`, `CYBERPULSE_WEB_URL`, `CYBERPULSE_READY_TIMEOUT` and `CYBERPULSE_BACKUP_DIR` (the last is consumed by `ops/backup.sh`). The normal deployment branch is `main`; use another branch only deliberately.

## Upgrade and rollback
- Pull the intended reviewed commit, run preflight, and keep a verified database backup.
- Apply with `docker compose up -d --build`; the API owns Alembic migrations and the collector waits for API health.
- Verify `/api/health/ready`, `/api/health/collector-runtime`, `/api/summary`, SIEM/TAXII read-only endpoints and the dashboard.
- If application validation fails, stop collector/API and roll back application images to the previous known-good commit. Do not automatically downgrade the database; restore the pre-upgrade backup only under an approved recovery procedure.

## Alert channels and integrations
- Keep Telegram token, chat ID, webhook secrets and any future SMTP credentials only in local secret storage / `.env`; never commit them or paste them into issue reports.
- Webhook destinations should use HTTPS. HTTP is for isolated test environments only and requires explicit opt-in.
- SIEM/TAXII and SOAR polling feeds are public read-only interfaces. Put an authenticated gateway or private deployment boundary in front of any integration that could expose internal telemetry. CyberPulse does not perform SOAR response actions.

## Runtime acceptance checklist (must be executed on the target Kali host)
- [ ] `docker compose ps`: db, api, collector and web are healthy.
- [ ] `curl -fsS http://127.0.0.1:18000/api/health/ready` succeeds.
- [ ] `curl -fsS http://127.0.0.1:18000/api/health/collector-runtime` shows a fresh heartbeat and advancing cycle number.
- [ ] Event, IOC, ATT&CK, correlation and early-warning counts update after a collector cycle.
- [ ] Telegram receives a controlled test alert with readable formatting; retry state is checked after a temporary delivery failure.
- [ ] TAXII discovery/collection and SIEM JSON/CEF/LEEF exports return valid responses.
- [ ] A PostgreSQL backup is created and a restore is verified on a separate test database.

CI and container builds are not substitutes for this host-level acceptance test.
