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
- The Docker collector healthcheck now reports unhealthy when the persisted runtime state is a fatal cycle failure, even if the heartbeat is still fresh.

## Retry policy

- Maximum total retries: 3 (bounded).
- Backoff factor: 0.8 seconds.
- Retryable status codes: 429, 500, 502, 503, 504.
- Retry-After support: enabled.
- Retried methods: GET, HEAD, OPTIONS, and POST. POST is used only for idempotent intelligence-query endpoints in this client.

## Operational notes

A single failed feed does not fail the whole RSS collection when other feeds succeed. The failed feed is persisted with its own status and sanitized error, allowing operators to distinguish a partial outage from a complete collection failure.

Runtime validation, full test execution, and deployment are part of the consolidated end-of-development verification requested for this project.
