# CyberPulse

Global Cyber Threat Intelligence dashboard — MVP. Public read-only dashboard, FastAPI backend, PostgreSQL, scheduled collectors and optional email/Telegram notifications.

## Current capabilities
- Collector execution telemetry for CISA KEV, RSS and NVD/FIRST enrichment, exposed through public source-health endpoints.
- Initial CyberPulse Risk Score (0–100) with visible data coverage and contributing factors; it is a transparent heuristic, not an official severity standard.
- Public dashboard source-health panel and risk indicators.

## IOC Reputation & Scoring
- Each IOC receives a transparent 0–100 reputation score using feed confidence (45%), source reliability (25%), freshness (20%) and source corroboration (10%).
- Freshness decays with a 30-day half-life; last-seen is preferred, then first-seen and record update time.
- API responses expose component scores, age, source count and scoring evidence; `/api/iocs/reputation/summary` provides aggregate metrics.
- Scores are heuristic prioritization aids, not probabilities, verdicts or proof that an indicator is active. Missing feed confidence is treated as neutral (50), not zero.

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
- Configure `THREATFOX_AUTH_KEY` and `URLHAUS_AUTH_KEY` in `.env`; collectors are skipped until credentials are configured. Obtain API keys from the abuse.ch services.
- ThreatFox requests the recent three-day window; URLhaus requests the recent URL feed. Both follow the normal collector interval.
- IOC presence is an intelligence observation, not proof that an indicator is currently malicious or active. Validate before blocking or taking action.

## MITRE ATT&CK integration
- Enterprise ATT&CK dataset ingested from the official MITRE ATT&CK STIX data repository.
- STIX 2.1 objects stored with stable STIX IDs, ATT&CK external IDs, descriptions, platforms, tactics, revocation/deprecation state and modified timestamps.
- Relationship objects retained for later group, software and technique correlation.
- Daily synchronization, public read-only APIs and an ATT&CK explorer in the dashboard.
- ATT&CK mappings are not automatically inferred from news text; no attribution is asserted without evidence.

## Included in MVP
- CISA Known Exploited Vulnerabilities (KEV) JSON ingestion.
- RSS ingestion (BleepingComputer, The Hacker News, Krebs by default).
- Deduplication by stable source key / URL.
- Public event list, keyword search and filters for category, source, CVSS severity and publication date.
- CISA KEV enrichment with CVSS metrics from NVD and EPSS probability/percentile from FIRST (no API key required; optional NVD key supported).
- Cross-feed article deduplication by canonical URL, source aggregation and CVE-based correlation indicators.
- Optional SMTP and Telegram notifications (off by default).
- Docker Compose deployment; services bind to localhost by default.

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

## Notifications
Notifications are disabled unless `ALERTS_ENABLED=true`. Configure SMTP and/or Telegram variables in `.env`. For Telegram, create a bot with BotFather, obtain the bot token, and set the destination chat ID. Never commit `.env`. See the official [Telegram Bot API](https://core.telegram.org/bots/api).

## Data quality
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
- Existing email/Telegram notifications remain opt-in through `ALERTS_ENABLED=true`. Configure SMTP or Telegram credentials in `.env`; notifications are limited to newly ingested vulnerability events.
- Configure `MALWAREBAZAAR_AUTH_KEY` and `EXPLOITDB_RSS_URL` in `.env`. MalwareBazaar requires an abuse.ch Auth-Key. Do not commit credentials.
- Scoring, correlations and attack-chain context remain evidence-led heuristics. A feed match or ATT&CK relationship is not attribution and does not prove that a technique occurred in a specific incident.


## Investigation Casebook
- The Intelligence Operations Center includes a browser-local casebook for investigation titles, status, analyst notes and a structured evidence register.
- Cases are stored in the current browser profile using local storage. They are not sent to the API, synchronized between devices, encrypted by CyberPulse or included in server backups.
- Export the casebook as JSON regularly. Clearing browser site data or changing browser/profile can remove access to locally stored cases. Avoid entering sensitive personal data or credentials.

## Priority alert configuration
- Notifications remain disabled unless `ALERTS_ENABLED=true`.
- Configure `ALERT_MIN_CVSS` (default 9.0) and `ALERT_MIN_EPSS` (default 0.50, equivalent to 50%) to set vulnerability notification thresholds.
- CISA KEV observations should be treated as a distinct priority signal. Alert deduplication and post-enrichment evaluation are part of the next collector hardening step.
