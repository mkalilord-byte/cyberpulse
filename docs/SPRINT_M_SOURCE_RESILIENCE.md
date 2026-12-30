# Sprint M — Source resilience and data quality

## Scope

This increment improves collector resilience and makes partial source outages visible without changing the existing database schema or alert-delivery semantics.

## Implemented

- A dedicated `source_http` client retries transient connection/read failures and HTTP `429`, `500`, `502`, `503`, and `504` responses with bounded exponential backoff.
- `Retry-After` is honored when supplied by the source.
- The retrying client is used for intelligence ingestion and read-only API requests.
- ThreatFox and MalwareBazaar query POSTs are retried because these requests are read-only intelligence queries. Telegram and arbitrary webhook delivery continue to use the original non-retrying request path to avoid duplicate side effects.
- RSS collection records one `CollectorRun` per feed in addition to the aggregate RSS task. Partial feed outages are therefore visible in source-health data.
- The collector logs attempted, successful, failed, and skipped RSS feed counts.
- If every RSS feed fails, the aggregate RSS task is marked failed rather than reporting a misleading success.
- The collector runtime health API includes dynamically registered sources, including individual RSS feeds, and computes their freshness using the existing interval policy.
- IOC reputation refresh now loads indicators with bounded keyset pagination and source observations in batches (1000 indicators by default), replacing the previous per-indicator N+1 query pattern and avoiding loading the full IOC inventory into memory. Each completed batch is committed so an interrupted run can safely resume on the next cycle.
- The Docker collector healthcheck now reports unhealthy when the persisted runtime state is a fatal cycle failure, even if the heartbeat is still fresh.
- The collector handles `SIGTERM` and `SIGINT` by finishing the active cycle, interrupting the idle wait, stopping the heartbeat thread, and persisting a clean `stopped` state. Docker allows up to three minutes for this graceful shutdown before forcing termination.

## Retry policy

- Maximum total retries: 3 (bounded).
- Backoff factor: 0.8 seconds.
- Retryable status codes: 429, 500, 502, 503, 504.
- Retry-After support: enabled and capped at 120 seconds; exponential backoff is capped at 30 seconds.
- Circuit breaker defaults: 3 consecutive failures; 1800-second cooldown (both configurable); applies only to external ingestion sources.
- IOC scoring batch size: 1000 indicators per query batch by default (`IOC_SCORING_BATCH_SIZE`).
- Retried methods: GET, HEAD, OPTIONS, and POST. POST is used only for idempotent intelligence-query endpoints in this client.

## Operational notes

A single failed feed does not fail the whole RSS collection when other feeds succeed. The failed feed is persisted with its own status and sanitized error, allowing operators to distinguish a partial outage from a complete collection failure.

Runtime validation, full test execution, and deployment are part of the consolidated end-of-development verification requested for this project.

## Consolidated verification checklist

- Run the full Python syntax and unit-test workflow, including the source retry and data-quality tests.
- Run PostgreSQL migration and collector integration smoke tests.
- Run the frontend TypeScript and production build.
- Build all production container images.
- On the deployed stack, verify transient source retry behavior, per-feed RSS run records, the aggregate RSS status, runtime health state, and the Data Quality panel.
- Confirm that Telegram and webhook delivery still use the original non-retrying path.
- Verify that no credentials or sensitive query values are exposed in persisted source errors or logs; common prefixed forms such as `client_secret`, `x-api-key`, and `access-token` are redacted.

## API visibility

- `GET /api/health/collector-runtime` exposes `quality.assessment.score`, `quality.assessment.band`, the measured `dimensions`, and actionable `findings`.
- The same response includes per-feed RSS freshness and status rows, plus the aggregate `source_summary`.
- `GET /api/health/collectors` and `GET /api/sources/{source_name}/runs` remain available for source execution history.
- A circuit-breaker skip is recorded as `skipped` with a sanitized explanation in `last_error`; it does not count as a successful refresh.
- The quality assessment is operational metadata only. It does not modify threat severity, IOC reputation, campaign confidence, or strategic risk scores.

## PostgreSQL backup and recovery

- Create a compressed, completion-marker-verified dump with `bash ops/backup.sh`.
- Backups are stored under the ignored `backups/` directory by default, with directory mode `0700` and archive mode `0600`. Override the location with `CYBERPULSE_BACKUP_DIR`.
- Restore with `bash ops/restore.sh backups/<archive>.sql.gz`. The script validates the archive, requires the exact confirmation word `RESTORE`, and creates a safety backup of the current database before applying the restore in one transaction.
- Restore replaces database objects and data in the configured CyberPulse database. Keep backup archives encrypted and off-host for disaster recovery; the local script does not provide off-site replication or encryption.
