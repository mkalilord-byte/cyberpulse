# Phase 11 — External Attack Surface Intelligence

## Objective
Add an evidence-led external attack-surface intelligence layer to CyberPulse. The collector builds an inventory from explicitly configured organization domains and IP addresses using public passive datasets. It does not scan or connect to monitored assets.

## Passive sources
- **crt.sh / Certificate Transparency**: certificate records, subject names, SAN-derived domains, issuer, validity dates and CT entry timestamps.
- **RDAP**: public domain registration details, registrar and nameserver references; IP allocation/network metadata for configured or passively discovered addresses.
- **Shodan passive DNS and host datasets (optional)**: historical/passive hostname-to-IP associations, ASN/network organization, observed ports, service banners and CVE references recorded by Shodan. Requires an operator-provided API key.

CyberPulse queries the data providers only. It never initiates TLS handshakes, port scans, HTTP probes, service checks, brute force, exploitation or other active interactions with monitored domains/IPs.

## Scope configuration
Configure on the collector in `.env`:
- `EXTERNAL_SURFACE_ORGANIZATION` — display/group name (default: `default`).
- `EXTERNAL_SURFACE_DOMAINS` — comma-separated domains explicitly in scope. Supports wildcard prefix input such as `*.example.com`, normalized to the base domain. Maximum 100 valid domains.
- `EXTERNAL_SURFACE_IPS` — comma-separated IPv4/IPv6 addresses explicitly in scope. Maximum 200 valid addresses.
- `SHODAN_API_KEY` — optional key for passive DNS, ASN and host/service dataset enrichment.

No domains or IPs are collected until an operator explicitly configures scope. Do not add third-party domains or addresses without an appropriate authorization basis. The configured organization label is an analyst grouping, not independent proof of ownership.

## Data model
Alembic revision `20261230_0006` adds:
- `external_surface_assets`: current deduplicated asset inventory and latest metadata.
- `external_surface_observations`: immutable, fingerprint-deduplicated observation history with source provenance.

Asset types: domain, subdomain, nameserver, certificate, IP and service. Observations retain provider, timestamp, source URL and structured evidence.

## API
- `GET /api/surface/summary` — inventory totals, asset-type counts and collection mode.
- `GET /api/surface/organizations` — organization exposure inventory summary.
- `GET /api/surface/organizations/{organization}` — organization exposure profile and asset inventory.
- `GET /api/surface/assets` — bounded searchable/filterable asset inventory.
- `GET /api/surface/assets/{asset_id}` — asset evidence, observation history, direct IOC matches, linked ATT&CK actor/campaign correlations and CVE references matched to CyberPulse vulnerability records.
- `GET /api/surface/timeline` — recent passive exposure observations.

All endpoints are read-only and use the existing public portal access model.

## Exposure and correlation semantics
- The optional Shodan exposure signal is a simple heuristic: a baseline plus bounded increments for passively observed ports and CVE references. It is not a validated risk rating, vulnerability verdict or exploitability assessment.
- A CVE reference from Shodan is correlated with CyberPulse CVE records by identifier; direct IOC matches can also be followed into stored ATT&CK actor, campaign, malware and tool relationships. It does not prove that the exact observed service/version is vulnerable.
- A passive service banner means the provider recorded it at some time; it does not prove that the service is currently reachable.
- CT certificate names indicate names present in logged certificates, not necessarily live DNS records or active hosts.
- RDAP registration/network data is descriptive and may reflect a registrar, hosting provider or allocation holder rather than the application owner.
- No data absence is interpreted as proof that an asset or exposure does not exist.
- Asset-to-organization grouping follows the operator-configured scope; it is not automated attribution.

## Operational safeguards
- Collection is bounded to 100 configured domains, 200 configured/discovered IPs, 3,000 CT records per domain, 100 Shodan hostnames and 100 service banners per IP.
- Provider requests use the shared bounded retry client and timeouts.
- Shodan API key is passed as a request parameter but is excluded from logged exception detail.
- No arbitrary target URL is accepted; only validated domains and IP addresses are used as passive dataset lookup keys.
- The collector records its run status in the existing collector health subsystem.
- If Shodan is not configured, CT and RDAP domain/seed-IP inventory remains available.

## Verification
CI covers input validation and explicit scope handling, fresh/legacy PostgreSQL migration, API summary/list routes, Python compilation, frontend production build and Docker images. Runtime collection against configured real-world domains and provider quotas must be observed after deployment; CI does not claim that provider data is complete or that the passive sources are always available.
