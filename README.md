# CyberPulse

> **License:** GNU Affero General Public License v3.0 or later ([AGPL-3.0-or-later](LICENSE)). Third-party dependency licenses and the automated inventory process are documented in [THIRD_PARTY_LICENSES.md](docs/THIRD_PARTY_LICENSES.md). CyberPulse is provided without warranty; see the full license text.


Global Cyber Threat Intelligence platform — public read-only dashboard, FastAPI backend, PostgreSQL, scheduled collectors and optional Telegram notifications.

## Current capabilities
- Collector execution telemetry for CISA KEV, RSS and NVD/FIRST enrichment, exposed through public source-health endpoints.
- Initial CyberPulse Risk Score (0–100) with visible data coverage and contributing factors; it is a transparent heuristic, not an official severity standard.
- Public dashboard source-health panel and risk indicators.

## IOC Reputation & Scoring
- Each IOC receives a transparent 0–100 reputation score using feed confidence (45%), source reliability (25%), freshness (20%) and source corroboration (10%).
- Freshness decays with a 30-day half-life; last-seen is preferred, then first-seen and record update time.
- API responses expose component scores, age, source count and scoring evidence; `/api/iocs/reputation/summary` provides aggregate metrics.
- Scores are heuristic prioritization aids, not probabilities, verdicts or proof that an indicator is active. Missing feed confidence is treated as neutral (50), not zero.

- IOC reputation scoring is implemented as a pure, unit-tested helper. Known feed reliability values are explicit and case-insensitive; unknown feeds use a provisional neutral 60/100 and are listed in scoring evidence rather than presented as assessed.
- Scoring evidence includes assessed/unknown source counts, source-reliability coverage, freshness basis and component values. Missing observation timestamps use a disclosed neutral freshness value; non-finite feed confidence is normalized to neutral.

## Organization & Country Intelligence
- A dedicated workspace builds organization and country profiles from the public event corpus.
- Organization matching uses a curated, explicit company/brand alias catalogue plus vendor names supplied by CISA KEV records. Profiles now show field-level evidence excerpts and offsets, heuristic roles (structured CISA vendor, vendor/product context, potentially affected entity, publisher/researcher or contextual mention), confidence labels, CVE references, and stored IOC / ATT&CK correlations across the full matched event set. Ambiguous short aliases are gated on cybersecurity context to reduce false positives.
- Country matching detects country-name mentions in article title, summary and source name. Country profiles expose the exact field and surrounding text for each match, mapped publisher-country breakdowns, reporting, vulnerability references and organizations co-mentioned across the full matched event set. Both organization and country profiles include monthly reporting trends with vulnerability and critical-event counts; these are reporting-volume indicators, not incident-frequency measurements.
- Publisher-country metadata is separately labeled when a source can be mapped to a known national CERT/CSIRT. It is not conflated with a country mentioned in an article.
- API: `GET /api/org-intel/overview`, `GET /api/org-intel/organizations?q=&country=&sector=`, `GET /api/org-intel/organizations/{slug}`, `GET /api/org-intel/countries?q=`, and `GET /api/org-intel/countries/{code}`.
- Organization and country analysis is computed from the latest 5,000 event records and cached for 60 seconds to avoid repeating the same corpus scan on every dashboard request. Event detail lists are capped at 30 records per profile; aggregate counts and co-mention calculations use the full bounded matched set.
- Important analytic limitation: role classification and confidence are deterministic text heuristics, not verified attribution. A “potentially affected” label is an investigation lead, not proof that the company was compromised. A country mention is not proof of victim location, attacker origin, infrastructure location or state responsibility. Co-mentions are contextual only. The curated organization catalogue is intentionally not an exhaustive global company registry.
- Sector and headquarters-country fields are reference metadata for the named organization, not a claim about the affected asset's location.

## Threat Actor & Campaign Intelligence
- ATT&CK ingestion includes intrusion-set and campaign STIX objects in addition to software and techniques.
- `/api/attack/actors` and `/api/attack/campaigns` expose groups/campaigns and their documented relationships to software, techniques and other framework objects.
- `/api/attack/actors/summary` provides actor and campaign counts.
- ATT&CK relationships represent published framework knowledge, not attribution of CyberPulse events or ownership of an IOC.

## Evidence-backed Actor & Campaign Correlation
- ATT&CK software objects retain their published aliases. IOC malware-family labels are matched only against exact software names or aliases.
- Actor links require an official STIX `uses` relationship between an intrusion set and the matched software object. Campaign links additionally require a STIX `attributed-to` relationship connecting the campaign and actor.
- Every link records the matched feed value, software STIX ID, relationship ID/type/direction, relationship description, scoring confidence and interpretation.
- These are contextual intelligence associations, not attribution of an IOC, malware sample or event to a threat actor/campaign.
- `GET /api/intelligence/graph` returns IOC, software, actor, campaign, event and technique nodes with provenance-bearing edges. The API expands actor/campaign correlations into explicit IOC → software → actor → campaign paths using the stored exact-name match and official STIX relationship evidence. Optional `q` searches nodes and retains their adjacent path.

## Automatic intelligence correlation
- Rebuilds explainable links after each collector cycle across IOC records, public events and MITRE ATT&CK Enterprise STIX objects.
- Exact IOC matches in event title, summary, URL or external ID create IOC-to-event links (95% confidence).
- Exact malware-family name matches to ATT&CK malware/tool objects create software context links; documented STIX `uses` / `used-by` relationships extend these to techniques and intrusion sets (85% / 70%).
- An explicit CVE identifier shared by an event and an ATT&CK object description creates a CVE evidence link (90%).
- Correlations are rebuilt idempotently from source records. Confidence is a heuristic evidence strength, not a probability or attribution verdict.
- API: `GET /api/correlations/summary` and `GET /api/correlations`.

## IOC Intelligence
- IOC ingestion from ThreatFox (malware-associated indicators) and URLhaus (malware distribution URLs).
- Normalized and deduplicated IPs, domains, URLs, MD5, SHA-1 and SHA-256 hashes, with source aggregation.
- Stores threat type, malware family, confidence, first/last seen, reference, tags and reporter when supplied by the feed.
- Read-only API and dashboard explorer with IOC type, source and malware filters.
- Configure `THREATFOX_AUTH_KEY`, `URLHAUS_AUTH_KEY` and `MALWAREBAZAAR_AUTH_KEY` in `.env`; collectors are skipped until credentials are configured. The three community APIs use an abuse.ch Auth-Key obtained from [auth.abuse.ch](https://auth.abuse.ch/). The same personal Auth-Key can be placed in all three variables.
- ThreatFox requests the recent three-day IOC window; URLhaus requests the recent URL feed; MalwareBazaar requests recent detections from the previous 48 hours and stores labelled file hashes. All follow the normal collector interval.
- To configure: create/sign in to an abuse.ch account, generate an Auth-Key in the account portal, then set the three variables in the untracked local `.env` file. Do not paste keys into GitHub, source files, screenshots or chat. Restart/recreate the collector after editing `.env` with `docker compose up -d --force-recreate collector`, then inspect `docker compose logs --tail=100 collector` for successful ingestion. A zero-record response can still be valid when the feed has no new matching records.
- The community APIs are free under abuse.ch fair-use terms; companies, networks or individuals using them for commercial/for-profit purposes may need the enhanced commercial API. Review the [ThreatFox](https://threatfox.abuse.ch/api/), [URLhaus](https://urlhaus.abuse.ch/api/) and [MalwareBazaar](https://bazaar.abuse.ch/api/) terms before commercial deployment.
- IOC presence is an intelligence observation, not proof that an indicator is currently malicious or active. Validate before blocking or taking action.

### IOC lifecycle and freshness
- `GET /api/iocs/lifecycle/summary` reports aggregate IOC freshness states: fresh (0–7 days), aging (8–30), stale (31–90), expired (over 90) and unknown (no usable observation timestamp).
- `GET /api/iocs/lifecycle?status=stale&limit=100` returns bounded IOC records with the selected timestamp, age in days and the timestamp basis used. Optional filters: `status`, `ioc_type` and `q`. The response reports scanned rows and whether its 2,000-record scan cap was reached.
- Timestamp precedence is `last_seen`, then `first_seen`, then `updated_at`. Future timestamps are clamped to age zero; missing timestamps remain unknown.
- The list endpoint scans at most 2,000 matching records per request and reports when that scan cap is reached.
- Freshness is an observation-age classification only. An expired or stale IOC is not necessarily benign, and a fresh IOC is not proof of current malicious activity. Validate indicators before operational blocking.

## MITRE ATT&CK integration
- Enterprise ATT&CK dataset ingested from the official MITRE ATT&CK STIX data repository.
- STIX 2.1 objects stored with stable STIX IDs, ATT&CK external IDs, descriptions, platforms, tactics, revocation/deprecation state and modified timestamps.
- Relationship objects retained for later group, software and technique correlation.
- Daily synchronization, public read-only APIs and an ATT&CK explorer in the dashboard.
- ATT&CK mappings are not automatically inferred from news text; no attribution is asserted without evidence.

## Core platform capabilities
- CISA Known Exploited Vulnerabilities (KEV) JSON ingestion.
- RSS ingestion (BleepingComputer, The Hacker News, Krebs by default).
- Additional public intelligence feeds: CERT-EU, UK NCSC, German BSI CERT-Bund, CERT Polska, Microsoft MSRC, Siemens ProductCERT, Cisco Talos, Palo Alto Unit 42, AWS Security Blog and Microsoft Security Blog. These are added to operator-configured `RSS_FEEDS` and deduplicated by feed URL.
- Threat-feed filters for company/vendor and country terms. These match mentions in article title, summary or source name; they are text searches, not verified affected-company attribution, incident location or attacker origin.
- Deduplication by stable source key / URL.
- Public event list, keyword search and filters for category, source, CVSS severity and publication date.
- Optional `company` and `country` query parameters on `/api/events` (for example `?company=Microsoft&country=Germany`). These perform mention-based filtering over indexed event text.
- CISA KEV enrichment with CVSS metrics from NVD and EPSS probability/percentile from FIRST (no API key required; optional NVD key supported).
- Cross-feed article deduplication by canonical URL, source aggregation and CVE-based correlation indicators.
- Optional Telegram notifications and JSON webhooks (off by default); SMTP delivery is deferred.
- Docker Compose deployment; services bind to localhost by default.

## Deployment requirements and network access

See [Deployment, Architecture and Network Requirements](docs/DEPLOYMENT_REQUIREMENTS.md) for the Kubernetes target architecture, initial sizing, inbound/outbound firewall rules, FQDN allowlist, proxy configuration and deployment acceptance checklist.

## Quick start (Kali/Linux)

The host ports are 18080 (dashboard) and 18000 (API), deliberately avoiding the common 8000/8080 ports used by other local projects.
1. Install Docker Engine + Compose plugin, or use a Docker-compatible Compose implementation. Do not modify the host Python environment.
2. Copy `.env.example` to `.env`.
3. Set a long random `POSTGRES_PASSWORD` and update `DATABASE_URL` to use the same password.
4. Start: `docker compose up --build -d`
5. Open dashboard: http://127.0.0.1:18080
6. API docs: http://127.0.0.1:18000/docs
7. Check logs: `docker compose logs -f api collector`

The collector runs immediately on startup, then repeats at `COLLECTOR_INTERVAL_SECONDS`. Initial defaults are 15 minutes. NVD enrichment is rate-limited conservatively when no API key is configured; the first enrichment pass can take several minutes.

## Database migrations (Alembic)

The API is the single owner of database schema upgrades. On startup it runs `alembic upgrade head` before becoming healthy; the collector waits for that API health check and verifies the recorded Alembic revision and required tables before writing data. The collector no longer creates or alters database tables independently.

- Existing PostgreSQL volumes are adopted by an additive baseline migration. Existing tables and records are retained; missing columns, tables and indexes are added with idempotent PostgreSQL DDL.
- New installations are created from the same migration history.
- Migrations are packaged in the API image under `backend/migrations`; the Alembic configuration is `backend/alembic.ini`.
- Back up the PostgreSQL volume before upgrading any production deployment and verify the backup can be restored.
- The initial baseline intentionally has no destructive downgrade. Future schema changes must use reviewed forward migrations; do not delete the database volume to resolve a migration issue.

CI exercises both an empty PostgreSQL database and a representative pre-migration schema containing existing event and alert records, then verifies that the collector can read and write against the migrated schema.

## Notifications
Notifications are disabled unless `ALERTS_ENABLED=true`. Configure Telegram variables in `.env`; SMTP delivery is deferred and `ALERT_CHANNEL_EMAIL` defaults to false. For Telegram, create a bot with BotFather, obtain the bot token, and set the destination chat ID. Never commit `.env`. See the official [Telegram Bot API](https://core.telegram.org/bots/api).

## Data quality
- `GET /api/intelligence/data-quality` reports IOC scoring coverage, missing/out-of-range scores, malformed evidence and indicators whose source reliability includes unassessed feeds. Provisional neutral source values are explicitly separated from known feed ratings.
- RSS stories are classified as `news` and are not proof that an incident is ongoing or confirmed.
- CISA KEV entries are vulnerabilities known to be exploited in the wild; `dateAdded` is the catalog addition date, not necessarily first exploitation.
- CVSS is the NVD severity score; EPSS is a probability estimate of exploitation activity in the next 30 days. They are different measures and neither replaces the CISA KEV exploitation flag.
- Newly ingested cross-feed articles are deduplicated by canonical URL and source names are merged; historical duplicates are not automatically deleted. CVE correlation counts matching records in the current event store; it is an indicator, not proof that reports describe the same incident.
- The MVP does not claim live global attack visibility. DDoS and ransomware claims require dedicated, separately validated sources.
- Source URLs and publication timestamps are retained. Validate each source's terms before public redistribution.

## Risk score methodology
The initial CyberPulse score uses only available factors and renormalizes weights over observed data: CVSS (25%), EPSS (35%), CISA KEV presence (25%) and documented ransomware evidence (15%). The API returns score, level, coverage and factors. Missing inputs are not treated as zero. The score is a CyberPulse heuristic and must not be interpreted as an official CVSS value or a substitute for organizational risk assessment.

## Collector telemetry
Each collection cycle records source, status, timestamps, event-store counts before/after, and a bounded error message. The public endpoints expose operational status only, not credentials or stack traces. RSS feeds are currently recorded as one logical source.

## MITRE ATT&CK API
- `GET /api/correlations/summary`
- `GET /api/correlations?limit=100`
- `GET /api/iocs/summary`
- `GET /api/iocs/reputation/summary`
- `GET /api/attack/actors`
- `GET /api/attack/campaigns`
- `GET /api/attack/actors/summary`
- `GET /api/intelligence/graph`
- `GET /api/iocs?q=example&ioc_type=domain&source=ThreatFox&limit=100`
- `GET /api/attack/summary`
- `GET /api/attack/tactics`
- `GET /api/attack/techniques?q=T1059&limit=100`
- `GET /api/attack/techniques/{external_id}`
- `GET /api/attack/groups`

The collector downloads the Enterprise STIX 2.1 bundle from the [MITRE ATT&CK STIX data repository](https://github.com/mitre-attack/attack-stix-data) at most once per 24 hours after a successful synchronization. Override the bundle URL with `MITRE_ATTACK_STIX_URL` if needed.

## Security notes before public deployment
This Compose file binds web/API ports to loopback. Do not expose it directly to the Internet. Before public release add TLS reverse proxy, admin authentication, rate limiting, secure headers, backup/restore testing, monitoring, dependency scanning and source-specific licensing review. Keep all secrets in an untracked `.env` or secret manager.

## Repository layout
```text
backend/       FastAPI read-only API and database models
collector/     CISA KEV + RSS collectors and notification adapters
frontend/      React dashboard
infra/         deployment notes and future reverse-proxy configuration
docker-compose.yml
.env.example
```


## Intelligence Operations Core
- Dedicated read-only aggregation APIs are exposed under `/api/intelligence`: `/summary`, `/malware`, `/campaigns`, `/vulnerabilities`, `/attack-chains` and `/timeline`.
- Malware profiles combine MITRE ATT&CK malware/tool objects, published aliases, matching IOC malware labels, existing correlations and documented actor relationships. IOC matching is contextual and does not establish sample identity or attribution.
- Campaign profiles combine ATT&CK campaign objects, published STIX relationships, linked event correlations and actor context. A missing link means the current collected sources do not provide evidence; it does not prove no relationship exists.
- Vulnerability intelligence aggregates existing event records and CVE identifiers with CVSS, EPSS and CISA KEV observations. Its priority index is a transparent heuristic using CVSS 40%, EPSS 35% and KEV 25%, normalized over available inputs; coverage is shown and missing data is not treated as zero.
- Attack-chain reconstruction maps event CVEs to ATT&CK technique descriptions only when the same CVE is explicitly present. Techniques are displayed in ATT&CK tactic order; this is not observed incident chronology and does not claim that every step occurred.
- Unified timeline combines event publication/collection dates and IOC first/last-seen observations. Timestamps are source/observation times and do not establish causal order.
- The dashboard includes an Intelligence Operations Center for malware profiles, campaign context, vulnerability prioritization, evidence-backed technique paths and a unified timeline.
- These endpoints are aggregations over the current database; they do not silently invent missing malware, campaign, exploit or incident relationships. For broader malware telemetry, configure and ingest additional vetted feeds in a future source-integration tranche.


## Priority Intelligence Expansion
- Malware sample intelligence can be collected from abuse.ch MalwareBazaar when `MALWAREBAZAAR_AUTH_KEY` is configured. Hashes are ingested as IOC records with family labels, tags, sample references and observation timestamps; sample binaries are never downloaded.
- Exploit-DB RSS references are ingested as vulnerability intelligence only when a CVE is explicitly present in the entry. A public exploit reference is not treated as proof of exploitation in the wild.
- The collector runs a sequential cycle on `COLLECTOR_INTERVAL_SECONDS` (default 900 seconds) and records source-level run status. Optional sources without credentials are skipped.
- `GET /api/intelligence/data-quality` reports data coverage, stale indicators, missing metadata, dangling correlation references and latest collector source status.
- `GET /api/intelligence/stix/bundle` exports a STIX 2.1 bundle containing supported ATT&CK objects/relationships and observable IOC indicators (IP, domain, URL and recognized file hashes). Events are not exported as incident claims.
- The Intelligence Operations Center exposes the data-quality panel and a STIX export link.
- Telegram notifications remain opt-in through `ALERTS_ENABLED=true`; SMTP delivery is reserved for a later deployment phase. The Alerting Engine covers priority vulnerabilities, high-confidence IOCs and optionally recent campaign intelligence; see the dedicated configuration section.
- Configure `MALWAREBAZAAR_AUTH_KEY` and `EXPLOITDB_RSS_URL` in `.env`. MalwareBazaar requires an abuse.ch Auth-Key. Do not commit credentials.
- Scoring, correlations and attack-chain context remain evidence-led heuristics. A feed match or ATT&CK relationship is not attribution and does not prove that a technique occurred in a specific incident.


## Investigation Casebook
- The Intelligence Operations Center includes a browser-local casebook for investigation titles, status, analyst notes and a structured evidence register.
- Cases are stored in the current browser profile using local storage. They are not sent to the API, synchronized between devices, encrypted by CyberPulse or included in server backups.
- Export the casebook as JSON regularly. Clearing browser site data or changing browser/profile can remove access to locally stored cases. Avoid entering sensitive personal data or credentials.

## Priority alert configuration
- Notifications remain disabled unless `ALERTS_ENABLED=true`.
- Configure `ALERT_MIN_CVSS` (default 9.0) and `ALERT_MIN_EPSS` (default 0.50, equivalent to 50%) to set vulnerability notification thresholds.
- CISA KEV observations bypass the CVSS/EPSS thresholds. The collector re-evaluates recent vulnerabilities after NVD/FIRST enrichment and persists successful notification fingerprints to avoid repeats.


## TAXII 2.1 ingestion
- Optional TAXII 2.1 client runs as a collector source. Configure `TAXII_DISCOVERY_URL`; discovery selects the first advertised API Root unless `TAXII_API_ROOT` is set explicitly.
- `TAXII_COLLECTION_IDS` is an optional comma-separated allowlist. If empty, all readable collections are considered. Use credentials only for collections you are authorized to access.
- Supports bearer token or HTTP Basic credentials, TAXII 2.1 media negotiation, collection object envelopes and `more/next` pagination. Page size defaults to 500 and the per-collection page cap defaults to 20.
- STIX object and relationship IDs are used for idempotent upserts. ATT&CK/STIX objects are normalized into the existing intelligence tables; supported indicator patterns are normalized into IOC records. Unsupported observable pattern expressions are skipped rather than guessed.
- HTTPS is required by default. `TAXII_ALLOW_HTTP=true` is intended only for a trusted isolated test network. Keep tokens/passwords in the untracked `.env`.
- The collector does not publish to TAXII servers; ingestion is read-only. `GET /api/intelligence/analyst?query=...` provides the evidence-grounded analyst brief.

## Alerting Engine
- All notifications remain disabled unless `ALERTS_ENABLED=true` and at least one delivery channel is configured.
- Vulnerability alerts: CISA KEV is critical known-exploitation evidence; a public Exploit-DB reference triggers a high-priority alert but is explicitly not treated as proof of in-the-wild exploitation; CVSS >= `ALERT_MIN_CVSS` (9.0 default) or EPSS >= `ALERT_MIN_EPSS` (0.50 default) also trigger prioritization.
- IOC alerts: `ALERT_IOC_REPUTATION_MIN` (90 default) and `ALERT_IOC_CONFIDENCE_MIN` (70 default); evaluated after IOC reputation scoring.
- Campaign alerts are opt-in separately with `ALERT_CAMPAIGNS_ENABLED=true`; newly modified campaign objects are considered in a rolling 24-hour window.
- Vulnerability, IOC and campaign notifications are persisted in the shared `alert_events` ledger and delivered through `alert_channel_deliveries`. A stable category/identity fingerprint prevents duplicate alert creation across collector restarts.
- Each channel has independent delivery status and bounded exponential retry. Successful dashboard persistence does not hide a failed Telegram or webhook delivery; SMTP remains deferred. The legacy `alert_deliveries` table is retained for compatibility with earlier collector deployments.
- Alerting is prioritization support, not incident detection or attribution. Thresholds should be tuned to source coverage and notification volume.

## Phase 7 — Unified Proactive Alert Engine
- The collector routes priority vulnerabilities, public exploit references, high-confidence IOCs, opt-in ATT&CK campaign updates and detected campaign hypotheses into the same persistent alert event ledger.
- Alert severity is evidence-aware: CISA KEV is critical known-exploitation evidence; a public Exploit-DB reference is high priority but does not prove exploitation in the wild; CVSS and EPSS remain distinct signals.
- Alert evaluation uses collector observation time for the 48-hour vulnerability review window, so a newly ingested record with an older source publication date is not silently missed.
- All alert categories use the existing dashboard, Telegram and webhook delivery pipeline, with per-channel delivery telemetry and bounded retries. The SMTP delivery code path is retained but disabled by default and deferred.
- The Proactive Alert Center provides searchable alert history and severity/category filters. Advanced Threat Intelligence and Alert Center are reachable from the main workspace navigation.
- Alerting remains opt-in: `ALERTS_ENABLED=false` by default. Thresholds are transparent prioritization rules, not incident confirmation, probability or attribution.

## AI Analyst
- `GET /api/intelligence/analyst?query=...` assembles relevant events, IOCs, ATT&CK objects and recorded correlations into an evidence bundle.
- With `AI_ANALYST_ENABLED=true`, the backend can call an OpenAI-compatible `/chat/completions` endpoint. If disabled or unreachable, it returns an evidence-only summary and does not fabricate a model response.
- Default model settings target Ollama on the Docker host at `http://host.docker.internal:11434/v1` with `qwen2.5-coder:7b`. This is optional; the feature remains in evidence-only mode until enabled.
- The model prompt requires evidence IDs, separation of facts/inference/gaps, and prohibits unsupported attribution. The original source records remain separately visible in the UI. For Ollama running on the Kali host, ensure its listener accepts connections from Docker (not only 127.0.0.1); the Compose `host.docker.internal` mapping is already configured.
- Before enabling a remote model, assess data handling and provider terms. Do not send sensitive or restricted intelligence to an external model without authorization.


## HTTP and container hardening
- Browser CORS is same-origin by default. Set `CORS_ORIGINS` to a comma-separated exact origin allowlist only when a separate trusted frontend must call the API.
- Nginx applies per-client request and connection limits, with a tighter limit for the AI Analyst endpoint, bounded request bodies and upstream timeouts. Excess traffic receives HTTP 429.
- Security headers are applied at the web edge and API; the dashboard CSP allows same-origin resources only.
- API and web containers run as non-root, with read-only root filesystems, dropped Linux capabilities and `no-new-privileges`. Writable runtime paths are limited to tmpfs.
- Compose publishes web/API only on loopback by default. Keep them private behind a TLS reverse proxy if remote access is required; do not expose the API port directly.
- This deployment remains a public read-only intelligence portal: no write/admin API or server-side user workspace is introduced. Authentication and RBAC should be added together with any future write-capable management features, not simulated with a browser-embedded shared secret.
- Nginx limits are per source IP and are an additional abuse-control layer, not a substitute for an upstream WAF/DDoS service. If deployed behind another reverse proxy, configure trusted client-IP handling there before relying on IP-based limits.


## Threat Intelligence Fusion Center
- The Fusion Center builds bounded, read-only views across IOC, event/vulnerability and ATT&CK entities using persisted CyberPulse intelligence correlations and published ATT&CK/STIX relationships.
- `GET /api/fusion/overview` reports entity/link counts and coverage context; `GET /api/fusion/clusters` returns connected evidence clusters; `GET /api/fusion/assessments` ranks those clusters; `GET /api/fusion/alerts` surfaces existing CISA KEV and high-reputation IOC observations.
- Cluster membership is based on stored correlation records and published STIX relationships, which are kept distinct from scored correlations. The engine does not infer a shared operator, incident, campaign or causal relationship. ATT&CK context remains framework knowledge, not attribution.
- The cluster risk index averages available IOC reputation and vulnerability priority scores. Coverage reports the share of cluster entities with a score. Link confidence is the existing correlation heuristic. None of these values is a probability or official severity rating.
- Each cluster exposes contributing entities, source references, relationship type, recorded correlation confidence where applicable, STIX relationship provenance and supporting evidence for analyst review. Cluster identifiers are deterministic for the same member set.
- Results are computed on demand from a bounded set of source records and correlations; no new persistent schema or database migration is required. Search retains matching entities and their immediate recorded neighbours.
- The dashboard includes priority assessments, connected evidence clusters and high-priority observations. The latter is a read-only triage view and does not replace configured Telegram/webhook alert delivery.
- Missing links reflect current source coverage and stored correlations, not proof that no relationship exists. Review original sources before operational decisions.


### Fusion Center: temporal and infrastructure analysis
- `GET /api/fusion/infrastructure` identifies shared-infrastructure candidates only when the same recorded IP, domain or URL IOC is independently linked through stored correlations to multiple ATT&CK entities. It returns the observable, linked entities, source references and reputation context.
- A shared observable is a lead, not proof of common ownership or an operator. CDNs, shared hosting, sinkholes and multi-tenant infrastructure can produce reuse across unrelated activity.
- `GET /api/fusion/timeline` provides chronological source/observation timestamps for entities within connected evidence clusters. Each cluster also includes an ordered timeline, inter-observation gaps and a count of members without timestamps.
- Temporal ordering uses event publication/collection, IOC first/last-seen and ATT&CK modification timestamps as available. It does not establish attack execution order, causal sequence or a single incident.
- Shared-infrastructure candidate edges are explicitly labelled and carry their IOC provenance. They are distinct from source-published STIX relationships and confidence-scored correlations.
- Pair expansion for shared infrastructure is bounded; the current Fusion Center uses a bounded source set and correlation set to keep request-time analysis predictable.


## Threat Campaign Detection Engine
- API: GET /api/fusion/detected-campaigns?q=&limit=50&window_days=30. The default temporal window is 30 days; supported range is 1–90 days.
- A candidate must contain at least two distinct signal families: shared IP/domain/URL infrastructure, repeated malware-family labels across distinct IOCs, CVE overlap across distinct event records, temporal co-occurrence, and cross-source corroboration.
- Confidence is a transparent weighted evidence-strength heuristic, capped at 85/100. It is not a probability, statistical confidence interval or actor-attribution score. The risk index is reported separately and averages available IOC reputation and vulnerability priority scores.
- Each hypothesis includes a deterministic ID, signal breakdown, evidence records, source references, related entities, temporal bounds and explicit caveats. Published ATT&CK campaign objects are shown separately as framework context; they are not used to assert that observed activity belongs to that campaign.
- The engine is read-only and computed on demand. It does not create database records, ATT&CK campaign objects, alerts or attribution statements. A shared observable by itself cannot produce a hypothesis.
- Results inherit the Fusion Center's bounded source and correlation coverage. Absence of a hypothesis means only that the available records did not satisfy the current rules; it is not evidence of absence.


## Campaign Lifecycle Tracking
- The dashboard tracks each detected campaign hypothesis across successful refreshes in the current browser profile. It records first/last seen, confidence score, signal-family count and a bounded history of lifecycle changes.
- Lifecycle states: emerging (new observation), strengthening (confidence increases by at least 10 points or new signal families appear), stable (no material change), weakening (confidence decreases by at least 10 points or signal families are lost), dormant (not returned by the latest successful refresh), and not currently detected (not returned by three consecutive successful refreshes).
- Hypotheses are matched across refreshes by stable hypothesis ID or by at least 50% Jaccard overlap of their entity IDs, allowing some cluster membership changes without immediately resetting history.
- A missing hypothesis is not considered terminated. It may reflect changing source coverage, bounded ingestion, loss of a signal, or a cluster changing shape. The dashboard deliberately avoids a definitive "closed" or "ended" state.
- Lifecycle data is stored in browser local storage under `cyberpulse.campaign-lifecycle.v1` and is not synchronized to the backend or other analysts. It is not encrypted by CyberPulse; clearing browser data removes the history. The tracker retains a bounded number of records and up to 30 changes per hypothesis.
- Tracking updates when the dashboard successfully retrieves the unfiltered campaign hypothesis set. It is an analyst convenience/history layer, not a server-side case-management or alerting workflow.


## Campaign Alerting & Early Warning Engine
- The collector evaluates the campaign hypothesis API after feeds and correlation rebuilds. It uses the same evidence-based campaign detection engine as the dashboard, so lifecycle transitions are monitored without an analyst keeping the browser open.
- Server-side campaign lifecycle is persisted in campaign_lifecycle_states. Successful detection runs update emerging, strengthening, stable, weakening, dormant and not-currently-detected states, with bounded transition history. Failed API calls do not age hypotheses or create false missed checks.
- Alert events are persisted in alert_events; delivery attempts are tracked independently in alert_channel_deliveries. Each channel has its own status, attempt count, error and delivered timestamp. Failed channels retry with bounded exponential backoff (maximum eight attempts), independently of successful channels.
- Native channels: dashboard history, Telegram Bot API and generic JSON webhooks. SMTP delivery code is retained but deferred and disabled by default. Dashboard history is exposed through read-only endpoints: GET /api/fusion/alert-events, /api/fusion/alert-summary and /api/fusion/campaign-lifecycle.
- Campaign triggers include first observation (minimum confidence threshold), strengthening (confidence delta or new signal family), reappearance after dormancy, high-reputation IOC within a detected hypothesis, and high risk-index observations. Confidence and risk are separate heuristics, not probabilities or attribution.
- ALERTS_ENABLED is the master opt-in switch and defaults to false. Campaign lifecycle evaluation can run while external notifications remain disabled. Set it to true only after configuring and reviewing the intended recipients/channels.
- Channel switches: ALERT_CHANNEL_DASHBOARD, ALERT_CHANNEL_TELEGRAM, ALERT_CHANNEL_EMAIL and ALERT_CHANNEL_WEBHOOK. Dashboard, Telegram and webhook default to true when the master switch is enabled; email defaults to false and remains deferred. Telegram requires TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID. SMTP variables are reserved for a later enablement phase.
- Webhooks: ALERT_WEBHOOK_URLS is a comma-separated list of HTTPS endpoints. Optional ALERT_WEBHOOK_SECRET is sent as a Bearer token. HTTP is rejected unless ALERT_WEBHOOK_ALLOW_HTTP=true, intended only for isolated trusted testing. Configure only endpoints you control or trust; the collector makes outbound POST requests to these destinations.
- Campaign thresholds: CAMPAIGN_ALERTING_ENABLED=true, CAMPAIGN_DETECTION_WINDOW_DAYS=30, CAMPAIGN_ALERT_MIN_CONFIDENCE=50, CAMPAIGN_ALERT_CONFIDENCE_DELTA=10, CAMPAIGN_ALERT_MIN_RISK=90, CAMPAIGN_ALERT_MIN_IOC_REPUTATION=90.
- Risk delta thresholds: RISK_DELTA_ENABLED=true, RISK_DELTA_THRESHOLD=8, RISK_DELTA_MIN_COVERAGE=20, RISK_DELTA_ALERT_DECREASES=false. Risk movement notifications also require ALERTS_ENABLED=true.
- CYBERPULSE_API_URL defaults to the internal Compose service http://api:8000. The collector waits for API service startup and retries failed evaluations in the next collection cycle. API endpoints remain read-only; state changes are written only by the collector.
- The browser-local Campaign Lifecycle view remains an analyst-local convenience. The server-side lifecycle and alert history are authoritative for autonomous early warning; they are not synchronized into the local casebook.
- The collector records dashboard alert history only when ALERTS_ENABLED=true. No notification is sent by default. Keep Telegram tokens, webhook URLs and secrets in the untracked .env; never commit them. Keep `ALERT_CHANNEL_EMAIL=false` until SMTP is intentionally enabled and validated.


### Strategic Risk Delta Engine
- The collector compares the global, curated organization, country-mention and sector indices after each successful strategic snapshot. It stores a stable per-entity baseline and the latest movement in `risk_delta_states`; the read-only dashboard endpoint is `GET /api/fusion/risk-deltas`.
- First observation establishes a baseline and never generates a risk-increase alert. Subsequent snapshots record the latest cycle delta; alert thresholds accumulate from the last successfully emitted risk-delta alert so several smaller movements can still produce one material notification.
- Default trigger: `RISK_DELTA_THRESHOLD=8` index points and `RISK_DELTA_MIN_COVERAGE=20` percent coverage on both compared snapshots. `RISK_DELTA_ENABLED=true` enables state tracking. Decrease/improvement notifications are opt-in with `RISK_DELTA_ALERT_DECREASES=true`; by default the engine records improvements without notifying.
- Risk delta alerts use the shared persistent alert ledger and per-channel delivery/retry pipeline. `ALERTS_ENABLED=true` is still required for notifications; risk movement state and dashboard history are tracked independently.
- Unassessed scores, entities missing from a bounded snapshot and low-coverage comparisons are never converted into zero or treated as proof of risk reduction. Only entities with a current measurable score are updated; absent entities retain their last assessed state and timestamp.
- The delta is measured in heuristic index points, not percent change, probability, confirmed compromise or loss forecast. Organization and country matching retain the Strategic Risk Engine's public-source and text-mention limitations.


### Alert Intelligence & Prioritization
- Each alert receives a transparent 0–100 triage priority score and a priority band, derived from severity plus available evidence such as CISA KEV, public exploit references, CVSS, EPSS, IOC reputation/confidence, source corroboration and strategic risk movement. Missing metrics add no bonus and are never treated as negative evidence.
- Stable correlation keys group repeated observations for the same CVE, IOC, campaign hypothesis or strategic-risk entity within `ALERT_CORRELATION_WINDOW_HOURS` (default 24; bounded to 1–168 hours). New evidence enriches the existing alert, increments its observation count and refreshes its last-seen timestamp instead of creating another alert row.
- A correlated observation that raises severity can enqueue a fresh notification to configured external channels; ordinary evidence enrichment updates the persistent dashboard record without sending repetitive messages.
- The Proactive Alert Center sorts by priority, displays the priority rationale, correlated observation count and first/last-seen times. The priority index is an analyst triage aid, not a probability, incident confirmation or automatic response instruction.

### Cyber Threat Early Warning System
- The collector creates a persistent early-warning assessment after each completed intelligence refresh. API: `GET /api/fusion/early-warning?limit=48`; history is retained for 90 days.
- The 24-hour assessment combines distinct public-source reporting volume, newly ingested CISA KEV entries, newly collected CVSS ≥ 9 vulnerability records, newly ingested high-reputation IOCs, emerging/strengthening campaign hypotheses, source diversity and independent signal-family convergence.
- Event-volume deviation is compared with the mean daily volume across the preceding six days, excluding the current 24-hour window. A volume anomaly is suppressed until the historical daily baseline has at least three events; the default multiplier is 2.5× and the current window must also contain at least five events.
- The index is deterministic and explainable (0–100), with watch/elevated/high/critical bands, confidence, coverage and per-signal contribution. It is an analyst triage heuristic, not a statistical forecast, probability, confirmed incident, causal finding or attribution.
- The first assessment establishes history. Missing, stale or uncollected data is not interpreted as zero threat. The dashboard shows baseline maturity, evidence coverage and the signals contributing to the current score.
- `EARLY_WARNING_ENABLED=true` enables assessment and history. External notifications require both `EARLY_WARNING_ALERTS_ENABLED=true` and the existing master switch `ALERTS_ENABLED=true`; notifications occur only on threshold crossing or material escalation and are grouped under a stable global early-warning alert thread.
- Defaults: `EARLY_WARNING_ALERT_THRESHOLD=65`, `EARLY_WARNING_VOLUME_MULTIPLIER=2.5`, `EARLY_WARNING_IOC_REPUTATION_MIN=90`. Snapshots are pruned after 90 days; alert history remains governed by the existing alert ledger.

### Entity-level Cyber Threat Early Warning
- The Early Warning workspace now complements the global index with persistent profiles for **curated organizations, sectors, country text mentions and named technologies**. API: `GET /api/fusion/early-warning/entities?limit=100`, with optional `entity_type=organization|sector|country|technology` and `q=...` filters.
- Organization, sector and country profiles are sourced from the Strategic Risk Delta state and matched against explicit, case-insensitive whole-name mentions in the recent public event corpus. A country match is only a text mention; it does not identify attack origin or victim location. Organization and sector mentions do not prove compromise.
- Technology profiles are restricted to vulnerability events that explicitly mention a product in a curated exact-match catalogue (including Exchange, SharePoint, Windows, Cisco IOS/ASA, Fortinet FortiOS, Ivanti Connect Secure, VMware ESXi/vCenter, Citrix NetScaler, Apache, OpenSSL, browser products, Atlassian, Oracle WebLogic, SAP NetWeaver, Palo Alto PAN-OS, Juniper Junos, MOVEit and F5 BIG-IP). No fuzzy vendor/product inference is performed; catalogue coverage is intentionally incomplete.
- Entity scores combine newly collected 24-hour event surges, CISA KEV mentions, CVSS ≥ 9 vulnerability mentions, linked high-reputation IOCs, emerging/strengthening campaign-label matches and strategic risk movement. Each profile stores its score, band, confidence, coverage, metrics, signal explanations, a 30-cycle history and up to five recent supporting source records (title, publisher, category, severity/CVSS and original HTTP(S) URL) so analysts can inspect the underlying evidence.
- Entity-level scoring is a separate deterministic triage heuristic (not a probability or forecast). Profiles with no observed acceleration can remain visible as WATCH for context. The first collection cycle after deployment initializes the state; entity history accumulates from that point.
- The entity state tables are created by the API-owned Alembic migration. The collector verifies the schema and is the only process that updates entity assessments. Runtime population and matching quality require validation against the deployed database and collected feeds.

## Collector Runtime & Data Quality
- The collector now initializes PostgreSQL with automatic retries and exponential backoff (the delay grows to a 60-second cap and retries continue until the database is reachable). A database outage during startup is logged explicitly; the collector does not silently exit before the first source run.
- A persistent singleton row in `collector_runtime_status` records process start, heartbeat, current/last cycle timestamps, next scheduled cycle, cycle duration, consecutive unexpected failures and per-cycle success/failure/skip counts.
- `GET /api/health/collector-runtime` exposes the collector heartbeat, database inventory, expected source status, last execution age, records added and source errors. It also reports publication-date coverage, CVSS/EPSS coverage for vulnerability records, IOC reputation-scoring coverage and the share of IOCs observed within 30 days. A source is marked stale when its last completed execution is older than twice the configured collection interval.
- The Collector & Data Quality dashboard refreshes diagnostics every 30 seconds and allows manual refresh. It distinguishes a collector that has never initialized from a stopped/stale process, and shows database record counts separately from feed execution status.
- Docker Compose healthchecks the API after startup and starts the collector only when the API is healthy, avoiding concurrent first-time schema initialization. The collector healthcheck evaluates the persisted heartbeat every 30 seconds; a missing/stale heartbeat marks the container unhealthy. Docker restart policies restart exited processes, but do not automatically restart a merely unhealthy container. The PostgreSQL volume is persistent and is not removed by these checks.
- Expected optional sources may report `skipped` when credentials or an optional endpoint are not configured. This is not a collector failure. Source-level failures are isolated and do not prevent later sources from running.
- A successful collector cycle can still be degraded when one or more sources fail. The runtime status is not a claim that every external source is available or that the collected intelligence is complete.
- The API and collector must use the same PostgreSQL database. If the runtime row is absent while the API can query the database, verify the collector's `DATABASE_URL`, container logs and Compose service health. Never use `docker compose down -v` for routine troubleshooting because it removes the persistent database volume.


## Advanced Threat Correlation & Attribution Analysis
- New read-only API router: `/api/analysis`.
- `GET /api/analysis/overview` reports bounded graph coverage by entity type and evidence family.
- `GET /api/analysis/paths?q=...` reconstructs bounded paths from a matching IOC, CVE, event, malware/tool, actor, campaign or ATT&CK technique to a selected destination kind. Maximum depth is 6 and results are capped at 100.
- `GET /api/analysis/hypotheses` surfaces multi-signal investigation leads from connected components containing at least two distinct stored correlation types/evidence families. Published ATT&CK relationships are deliberately excluded from hypothesis component construction.
- `GET /api/analysis/entity/{kind}/{id}` returns the neighboring entities and provenance for an individual graph node.
- Explicit CVE identifiers extracted from event title/summary/external ID become first-class graph nodes, allowing two reports to be connected through the same named vulnerability without asserting they describe the same incident. Evidence classes remain separate: (1) persisted CyberPulse correlations with their recorded heuristic confidence and source evidence; (2) published ATT&CK STIX relationships, with no incident confidence; (3) exact IOC malware-label overlaps, explicitly contextual and unscored.
- Shared IP/domain/URL observables remain visible as intermediary IOC nodes in a path. CyberPulse does not create direct actor-to-actor links from shared infrastructure.
- Graph construction is bounded to the top/recent 2,500 IOC records, 2,000 event records, 3,000 ATT&CK objects, 12,000 stored correlations and 8,000 published STIX relationships. The in-process graph snapshot is cached for 45 seconds.
- Path search defaults to excluding published ATT&CK knowledge links; users can opt in when framework context is useful. When a published relationship is traversed in reverse, the UI displays the traversal direction separately from the STIX relationship direction. Paths describe graph connectivity, not attack execution chronology.
- Multi-signal leads are investigative candidates only. They are not confirmed incidents, campaigns, common operators or attribution. Correlation confidence is heuristic, not a probability.


## Strategic Cyber Risk Intelligence
- Workspace: Strategic Cyber Risk Intelligence. APIs: GET /api/strategic-risk/overview, /history and /report.
- The global, organization, country and sector indices combine available vulnerability severity/exploitability, linked IOC reputation, recorded links to ATT&CK campaign/intrusion-set objects and critical-event share. The index is coverage-aware: missing components are excluded and remaining weights are renormalized.
- Component weights: vulnerability 45% (CVSS 55%, EPSS 30%, CISA KEV 15% within the vulnerability component), IOC reputation 25%, campaign-link density 20%, critical-event share 10%. The result is a heuristic index, not a probability, loss forecast or official risk rating.
- Organization rankings include only the curated organization catalogue. Dynamic vendorProject names extracted from CISA KEV are retained in Organization & Country Intelligence as unclassified vendor/product entities until reviewed; they are not automatically treated as companies or included in company risk rankings.
- Organization and country associations derive from deterministic aliases and explicit title/summary mentions in the bounded public-event corpus. They do not prove compromise, victim status, attack origin or geopolitical attribution. Country publisher breakdown is not an attack-origin indicator. Sector groupings inherit curated organization metadata.
- Entity-specific risk indices are calculated only when at least one measurable vulnerability (CVSS/EPSS/CISA KEV), IOC reputation, stored ATT&CK campaign link or critical-event signal exists. Text mentions without those signals are labelled unassessed (`score=null`), not assigned a misleading 0/100. Executive rankings and Telegram briefs omit unassessed entities and report their counts separately.
- The global index continues to include a measurable zero critical-event share when records exist; the stricter unassessed rule applies to organization/country mention profiles, where a mention alone is not a risk signal.
- Analysis is bounded to the latest 5,000 event records, 5,000 IOC records, 12,000 stored correlations and 3,000 ATT&CK objects. The UI displays coverage and source limits. The monthly chart shows event volume, not historical risk-score values.
- The collector automatically persists a strategic snapshot after each successful collection cycle in strategic_risk_snapshots, retaining the latest 1,000 snapshots. The history API returns the recorded global index history; history begins only after this feature is deployed.
- The API process caches the expensive strategic snapshot for 90 seconds and shares it between the overview and executive-report endpoints. This reduces repeated full-corpus calculations while allowing new collector data to appear after the short cache window. The cache is process-local and is not a historical data store.
- An executive brief can be generated from the dashboard or GET /api/strategic-risk/report. Automatic daily or weekly executive briefs can be delivered through the existing dashboard, Telegram and webhook channels; SMTP delivery remains deferred. Telegram messages use real line breaks and distinguish assessed organization/country indices from unassessed text mentions. Configure STRATEGIC_RISK_REPORTS_ENABLED=true and STRATEGIC_RISK_REPORT_FREQUENCY=daily (or weekly). Delivery remains subject to ALERTS_ENABLED=true and the existing per-channel switches/credentials. The period key prevents repeated delivery within the same day/week.
- Strategic reports are informational public-source intelligence, not an assessment of an organization's internal security posture. Keep all alert credentials in the untracked .env.


## Advanced Threat Intelligence — Phase 6

Phase 6 adds CVE-centric exploit evidence and enriched ATT&CK malware/software profiles.

### Exploit Intelligence API

- `GET /api/advanced-intel/exploits` — CVE aggregation with CVSS, EPSS, CISA KEV and Exploit-DB evidence.
- `GET /api/advanced-intel/exploits?q=CVE-2026-12345` — search CVE identifiers, event titles, summaries and sources.
- `GET /api/advanced-intel/exploits?status=known_exploited` — filter confirmed known-exploitation records from CISA KEV.
- `GET /api/advanced-intel/exploits?status=public_exploit_reference` — filter public Exploit-DB references.
- `GET /api/advanced-intel/coverage` — source and dataset coverage counters.

Evidence semantics are intentionally distinct:
- **CISA KEV** is treated as known exploitation in the wild.
- **Exploit-DB** is treated as a public exploit reference; it does not prove exploitation in the wild.
- Missing matches mean no evidence in the currently collected sources, not proof that no exploit exists.

The vulnerability component of the Strategic Risk Engine now considers public Exploit-DB references alongside CVSS, EPSS and CISA KEV. Its internal vulnerability-component weights are CVSS 50%, EPSS 25%, CISA KEV 15% and public Exploit-DB reference 10% (the reference signal is capped at 75/100), renormalized over available evidence. The overall strategic index dimensions remain unchanged.

### Malware Intelligence 2.0 API

- `GET /api/advanced-intel/malware` — ATT&CK malware and tool profiles enriched with exact, case-insensitive IOC malware-family and alias matches.
- `GET /api/advanced-intel/malware?q=LockBit` — search malware names and aliases.

Profiles include IOC counts, source diversity, reputation summaries, observation recency and documented ATT&CK relationships. Exact malware labels and framework relationships are contextual leads only; they do not prove infection, sample execution or actor attribution.

The dashboard exposes these capabilities under **Advanced Threat Intel**. All views are bounded and read-only; the existing collector remains responsible for source ingestion.

- `GET /api/advanced-intel/attack-coverage` — aggregate explicit ATT&CK technique references and stored event-to-technique correlations by tactic, with source evidence and limitations.

ATT&CK coverage is a measure of technique mapping in collected public intelligence, not the defensive detection coverage of an organization. Unmapped events are not treated as proof that no technique applies.

- `GET /api/advanced-intel/campaigns` — ATT&CK campaign profiles with separately reported framework relationships and stored event/IOC correlation evidence. Assessment states distinguish `telemetry_linked`, `framework_context_only` and `unassessed`; no actor attribution is inferred.


## Sprint B — IOC Lifecycle & Intelligence Quality
- `GET /api/iocs/lifecycle/summary` and `GET /api/iocs/lifecycle` expose deterministic freshness states (fresh ≤7d, aging ≤30d, stale ≤90d, expired >90d, unknown when timestamps are absent). Last-seen takes precedence over first-seen and record update time. Freshness is not a maliciousness verdict.
- IOC reputation uses feed confidence (45%), source reliability (25%), freshness (20%) and distinct-source corroboration (10%). Known source ratings are explicit; unknown feeds use a provisional neutral value and remain visible as unassessed in evidence.
- `GET /api/intelligence/source-reliability?window_days=30` summarizes observed collector success/failure, skipped runs, median duration and collector-reported item counters over a bounded 5,000-run window. This measures execution telemetry only, not source accuracy or completeness.
- `GET /api/intelligence/iocs/quality-review` provides a read-only, bounded queue of IOC records with weak/missing evidence (low confidence/reputation, single-source observation or old/missing timestamps). It does not declare false positives and never suppresses, deletes or changes indicators.
- Data-quality reporting distinguishes missing scores, unknown source ratings, malformed scoring evidence and dangling correlation references. Heuristic evidence must be reviewed before operational decisions.


## Sprint C — IOC Source Provenance & Corroboration
- Individual IOC source observations are persisted in `ioc_source_observations`, keyed by IOC and feed. Each record retains per-source confidence, first/last seen, reference, feed metadata and observation time.
- The migration backfills legacy aggregated source names conservatively; fields unavailable in historical records remain unknown. The collector writes and updates source observations on subsequent feed ingestions.
- IOC reputation corroboration now counts distinct persisted source observations instead of parsing the width-limited legacy `iocs.source_name` summary. The scoring evidence includes each source observation and explicitly identifies whether the score used persisted provenance or a legacy fallback.
- `GET /api/iocs/{id}/sources` exposes the evidence trail for an individual indicator. `/api/intelligence/data-quality` reports source-observation coverage.
- Independent feed names do not necessarily imply independent upstream collection: providers may share upstream datasets. Corroboration is therefore evidence of multiple reporting sources, not proof of independent confirmation or maliciousness.


## Sprint D — Intelligence Correlation & Campaign Quality
- `GET /api/analysis/quality` exposes a bounded, read-only review of deduplicated graph relationships, with observation counts, source-record provenance, recorded correlation confidence and explainable quality components.
- `GET /api/analysis/hypotheses` now includes a per-investigative-lead evidence-quality summary: duplicate collapse, assessed versus context-only links, weak-link count, average quality index and a review classification. The classification describes evidence completeness, not confirmed campaign identity.
- Optional `band` filter: `strong_review_candidate`, `moderate_review_candidate`, `weak_review_candidate` or `context_only`; `limit` is capped at 500.
- Duplicate observations are grouped by unordered endpoint pair, evidence family and relationship type. The response retains the number and IDs of grouped observations and keeps the strongest recorded correlation confidence plus the latest observation timestamp.
- Stored CyberPulse correlations receive a deterministic 0–100 evidence-quality index based on recorded heuristic confidence (60%), evidence detail (15%), provenance (10%) and recency (15%). The index ranks evidence completeness for analyst review; it is not a probability or confirmation.
- Published ATT&CK knowledge relationships, explicit CVE mentions and exact malware-label overlaps remain context-only and unscored. Weak correlations are surfaced, never automatically deleted or suppressed.
- The dashboard includes a dedicated **Correlation Quality** workspace with quality bands, duplicate counts, source evidence and reasons for each assessment. The API and UI remain read-only.
- The bounded graph retains its existing source limits and 45-second process-local cache. Shared feed infrastructure, generic malware labels and reused upstream datasets can create apparent overlaps; no actor attribution, causal chain or common campaign identity is inferred.


## Sprint E — Evidence Gaps & Investigation Prioritization
- `GET /api/analysis/gaps` exposes a bounded, read-only investigation queue for IOC and vulnerability entities without persisted CyberPulse correlation links.
- Entities with only contextual ATT&CK, explicit-CVE or malware-label relationships remain visible as context-only evidence gaps; contextual links are not promoted to incident correlations.
- Vulnerability review priority uses available CVSS (65%) and EPSS (35%) signals, with severity used only as a fallback when numeric measures are absent. IOC priority uses available reputation (45%), confidence (25%), freshness (20%) and distinct-source count (10%) signals.
- Missing components are excluded and remaining weights are renormalized. The response exposes component values, coverage, priority band, gap type, graph scan counts and interpretation caveats.
- Priority bands are `urgent_review`, `high_review`, `standard_review`, `low_review` and `unassessed`. The `min_priority` parameter filters scored items; unassessed items remain available when the threshold is zero.
- The dashboard adds an **Evidence Gaps** workspace with priority filtering, source links, component-level explanations and explicit interpretation safeguards.
- A missing relationship means no matching persisted link was found in the bounded graph, not proof that no relationship exists. Priority is a review-ordering heuristic, not a probability, compromise verdict, exploit confirmation or attribution.


## Sprint F — Threat Intelligence Enrichment 2.0
- Vulnerability records retain NVD CVSS vector/version, CWE identifiers, English NVD description, vulnerability status, publication and last-modified timestamps.
- CISA KEV observations retain date added, remediation due date, required action and known-ransomware-campaign-use metadata. Existing KEV rows are refreshed in place when the catalogue changes.
- NVD and FIRST EPSS enrichment updates all local records for a CVE and keeps the existing daily retry behavior when either upstream request fails.
- New read-only APIs: `GET /api/advanced-intel/enrichment/coverage` and `GET /api/advanced-intel/enrichment/vulnerabilities?q=&status=&limit=&offset=`.
- The dashboard adds **Enrichment Quality**, showing NVD/EPSS coverage, pending/partial/complete/stale states, CVSS vectors, CWE links, KEV remediation context and source records.
- Enrichment status measures local field availability and refresh age, not vulnerability safety. CVSS, EPSS and KEV remain separate signals; absence from KEV is not a negative exploitation finding.


## Predictive Threat Intelligence (Sprint H)
- API: `GET /api/fusion/predictive?horizon_hours=24&entity_limit=30` returns a global trend and per-entity outlooks from persisted early-warning history.
- The engine uses bounded linear extrapolation over timestamped 0–100 early-warning scores, with trend direction, segment acceleration, residual volatility, coverage and a heuristic confidence indicator. The default horizon is 24 hours; accepted horizons are 1–168 hours.
- A projection is available only after at least three valid assessments spanning two hours. Insufficient history is explicitly unassessed and is never represented as a zero or low-risk forecast.
- Projections are capped to the index range. Confidence describes history/fit quality; it is not the probability of an attack, compromise or incident. The dashboard shows observed score, projected score, direction, confidence, trend rate, volatility and entity-level projected movement.
- Limitations: the method extrapolates recent index movement and cannot model causal relationships, adversary intent, source outages, reporting bias or future changes in collection coverage. Analysts must inspect the underlying evidence before acting.


## CTI Executive Reporting & Intelligence Export (Sprint I)
- Dashboard workspace: **Executive Reports** provides a decision-oriented strategic brief with the current global evidence-weighted risk index, coverage, analyzed event volume, priority organization/country findings and persisted global risk history.
- API: `GET /api/strategic-risk/report` returns the complete structured executive brief.
- Downloads: `GET /api/strategic-risk/report/export?format=html|csv|json` returns a print-ready HTML brief, a spreadsheet-friendly CSV of global and priority findings, or the full JSON dataset. Unsupported formats return HTTP 400.
- HTML exports escape report values before rendering and include methodology and limitations. Exports are generated on demand from the same cached strategic snapshot as the dashboard; no report is presented as an internal security assessment.
- Risk scores remain coverage-aware heuristic indices, not probabilities, loss forecasts or proof of compromise. Organization/country text matches do not establish victim status or attack origin.


## STIX 2.1 & TAXII 2.1 Intelligence Sharing (Sprint J)
- STIX bundle export: `GET /api/intelligence/stix/bundle` exports supported IOC indicators and MITRE ATT&CK domain objects/relationships using STIX 2.1 object structures. Unsupported IOC observable types are omitted rather than guessed; raw event records are not asserted as confirmed incidents.
- TAXII 2.1 discovery: `GET /taxii2/`; API root: `GET /taxii2/api/`.
- Collection discovery: `GET /taxii2/api/collections/`; collection details: `GET /taxii2/api/collections/cyberpulse-public-cti/`.
- Objects: `GET /taxii2/api/collections/cyberpulse-public-cti/objects/`; individual object: `GET /taxii2/api/collections/cyberpulse-public-cti/objects/{stix-object-id}/`; manifest: `GET /taxii2/api/collections/cyberpulse-public-cti/manifest/`.
- Supported TAXII filters: `match[type]`, `match[id]`, `match[version]`, `added_after`; bounded pagination uses `limit` and `next`. TAXII responses use `application/taxii+json;version=2.1`.
- The collection is public and read-only (`can_read=true`, `can_write=false`). No API key or client credential is required. This is a deliberate public-sharing surface; deploy behind an access-control layer if a private feed is required.
- The collection currently materializes its STIX objects from the live CyberPulse database on request. Version/added-after filtering uses STIX modified/created timestamps as the collection's incremental cursor; this is not a historical TAXII object-version store.


## SIEM / SOAR & External Integrations (Sprint K)
- SIEM pull feed: `GET /api/integrations/siem/events?format=json|cef|leef&limit=100&after_id=0`. JSON is paginated with a monotonic `next_after_id`; CEF and LEEF are newline-delimited for ingestion by common SIEM pipelines.
- IOC feed: `GET /api/integrations/siem/iocs?limit=100&after_id=0`, with IOC type, source, reputation, confidence, timestamps and tags.
- SOAR polling feed: `GET /api/integrations/soar/alerts` returns high/critical public events only. CyberPulse does not execute external response actions or accept public acknowledgements.
- Incremental SIEM/IOC/SOAR cursors are append-only by record ID. Later enrichment or reputation changes to an already-exported record are not replayed; SIEM consumers should periodically reconcile existing IDs until a versioned change-feed is introduced.
- Integration discovery: `GET /api/integrations/health` and `GET /api/integrations/webhook-contract`. Existing collector outbound webhook delivery is configured with `ALERT_WEBHOOK_URLS` and optional `ALERT_WEBHOOK_SECRET`; the collector sends the configured secret as an Authorization Bearer token. Secrets are never returned by the API.
- These feeds are public and read-only. Deploy behind an authenticated gateway or private network before connecting a private SIEM/SOAR; do not expose internal asset data in the public instance.


## Production Readiness & Operations (Sprint L)
- Liveness/readiness: `GET /api/health/live` and `GET /api/health/ready`; readiness returns HTTP 503 if PostgreSQL or Alembic schema is unavailable.
- Operations: `GET /api/health/diagnostics` exposes safe inventory and last completed collector timestamp; `GET /api/health/metrics` exposes low-cardinality Prometheus gauges.
- Run `sh ops/preflight.sh` before deployment. The production runbook in `docs/PRODUCTION_RUNBOOK.md` covers deployment gates, monitoring, backups, restore, rollback and target-host acceptance.
- Runtime acceptance on Kali remains mandatory: database persistence, collector heartbeat/cycle, ingestion, dashboard, TAXII/SIEM and Telegram delivery/retry must be verified on the actual host.


## External Attack Surface & Threat-informed Exposure Prioritization
- Phase 11 inventories explicitly configured domains and globally routable IP addresses using passive Certificate Transparency, RDAP and optional Shodan datasets. No active scans, probes or service handshakes are performed.
- Asset records retain source provenance and observation history; public APIs expose organization profiles, asset detail, timeline and search.
- Phase 12 correlates provider-observed CVE references with CyberPulse CVSS, EPSS and CISA KEV data, and combines them with passive service exposure, IOC reputation and stored ATT&CK context.
- Exposure priorities are explainable heuristics with visible component scores, evidence coverage and confidence. Provisional and insufficient-evidence results are not low-risk verdicts.
- APIs: `GET /api/surface/summary`, `/api/surface/organizations`, `/api/surface/assets`, `/api/surface/timeline`, `/api/surface/prioritization`, and asset assessment/detail routes.
- Scope is operator-configured with `EXTERNAL_SURFACE_ORGANIZATION`, `EXTERNAL_SURFACE_DOMAINS`, `EXTERNAL_SURFACE_IPS`; optional `SHODAN_API_KEY` enables passive host enrichment.
- CVE references do not prove that the exact observed service version is vulnerable. Passive banners may be historical; no missing observation proves an asset is safe. Human validation remains required.
