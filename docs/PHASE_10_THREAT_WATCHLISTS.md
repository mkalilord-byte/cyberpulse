# Phase 10 — Threat Watchlists & Continuous Monitoring

## Goal
Turn CyberPulse into a continuous monitoring workspace. Analysts can maintain shared watchlists and the collector evaluates them after each intelligence ingestion cycle. New matches are persisted with evidence and routed through the existing dashboard/Telegram alert-delivery queue.

## Watchlist target types
- `ioc`: exact IP, domain, URL or hash match against normalized IOC inventory.
- `cve`: CVE identifier match against vulnerability intelligence, including CISA KEV and Exploit-DB source evidence.
- `actor`: exact threat-actor / intrusion-set name or alias match in ingested ATT&CK/TAXII objects.
- `campaign`: exact campaign name match in ingested STIX/TAXII objects.
- `country`: country text mentions in public event titles and summaries.
- `sector`: sector text mentions in public event titles and summaries.

Country and sector matches are text signals only. They do not prove victim location, attack origin or confirmed impact. An Exploit-DB reference does not prove exploitation in the wild.

## API
- `GET /api/watchlists` — public list, items and alert counts.
- `GET /api/watchlists/{id}` — public watchlist detail.
- `GET /api/watchlists/alerts?status=new|acknowledged|all&limit=100` — alert and notification history.
- `POST /api/watchlists` — create watchlist (admin token required).
- `PATCH /api/watchlists/{id}` — enable or pause a watchlist (admin token required).
- `POST /api/watchlists/{id}/items` — add a target (admin token required).
- `DELETE /api/watchlists/{id}/items/{item_id}` — remove a target (admin token required).
- `POST /api/watchlists/alerts/{id}/acknowledge` — acknowledge an alert (admin token required).

Mutation requests use the `X-Watchlists-Token` header. Configure a long random `WATCHLISTS_WRITE_TOKEN` in the API environment. If it is unset, the API remains public/read-only and mutation endpoints return HTTP 503. The frontend keeps the supplied token in page memory only; it is not persisted in browser storage.

## Monitoring and notifications
- Collector evaluates enabled watchlist items after the collection, correlation and early-warning jobs.
- IOC-to-framework correlations are monitored separately from the IOC's base observation.
- Actor/campaign links use stored CyberPulse correlations; they are not inferred attribution.
- CVE matches distinguish CISA KEV evidence from Exploit-DB public exploit references.
- New matches are deduplicated by watchlist item, match class and source record/correlation ID.
- Each match is persisted in `watchlist_alerts` and the shared `alert_events` history.
- Dashboard and Telegram deliveries use the existing `alert_channel_deliveries` retry mechanism. Telegram requires `ALERTS_ENABLED=true`, `ALERT_CHANNEL_TELEGRAM=true`, and the existing bot token/chat ID; dashboard history remains available independently.
- Monitoring can be disabled with `WATCHLISTS_MONITORING_ENABLED=false`.

## Data model
Alembic revision `20261230_0005` adds:
- `watchlists`
- `watchlist_items`
- `watchlist_alerts`

The migration is additive. Existing intelligence records and alert history are not rewritten.

## Operational and security notes
- Read operations are public, consistent with the public CTI portal.
- Mutations require the shared administration token; no authentication token is exposed by read endpoints.
- Watchlists are shared across users, not private per-account.
- The collector bounds item and match queries to prevent unbounded scans.
- No arbitrary outbound requests are made from watchlist targets.
- Alerts are evidence-backed monitoring matches, not confirmed incidents, attribution, or probability statements.
- Runtime verification against the deployed Kali instance remains a separate release check.

## Verification
Phase 10 adds unit tests for target normalization and administration-token enforcement. Full Python, PostgreSQL migration, TypeScript/Vite and Docker CI are required before merge/deployment.
