# Phase 9 — Threat Hunting & Intelligence Investigation

## Goal

Provide a read-only investigation workspace that pivots across CyberPulse's already collected public CTI evidence. The phase does not create incident claims, actor attribution, causal links, or new intelligence facts.

## Delivered capabilities

- Search across stored IOCs, public events, and MITRE ATT&CK/TAXII actor, campaign, malware and tool objects.
- IOC investigation profile with source observations, reputation/scoring context, explicit correlation links, linked events and related framework objects.
- Threat actor/campaign/software investigation profile with published STIX relationships separated from CyberPulse telemetry correlations.
- Evidence timeline assembled from source events, IOC source observations and published STIX relationships, scoped to a query, IOC or ATT&CK/TAXII object. Text searches also pivot through matching ATT&CK/TAXII entities to their explicit telemetry correlations and framework relationships.
- Export of bounded investigation reports in JSON and standalone HTML from the browser.
- Dedicated Threat Hunting & Investigations workspace in the application sidebar.

## API

- GET /api/investigations/search?q=<term>&limit=25
- GET /api/investigations/ioc/{ioc_id}
- GET /api/investigations/entity/{stix_id}
- GET /api/investigations/timeline?q=<term> (includes matching ATT&CK/TAXII entity pivots and their linked evidence)
- GET /api/investigations/timeline?ioc_id=<id>
- GET /api/investigations/timeline?stix_id=<stix-id>
- GET /api/investigations/report?q=<term>&limit=50

All endpoints are read-only and bounded. No new database tables or schema migration are required. The report endpoint returns structured evidence; the UI exports JSON and a standalone HTML document.

## Evidence handling and interpretation

- Every IOC retains its source, type, observed timestamps, reference and scoring fields.
- Events retain source, original reference, publication/collection time and available CVSS/EPSS context.
- ATT&CK/TAXII framework relationships are displayed as published framework knowledge.
- CyberPulse telemetry correlations are displayed separately and retain their evidence payload and confidence score.
- Search matches alone do not create relationships.
- Shared infrastructure, temporal proximity, malware family labels and ATT&CK relationships do not prove actor attribution, compromise, campaign participation or causality.
- A lack of stored matches is not proof that activity did not occur.

## Verification status

Unit tests cover investigation serialization, source provenance and timeline ordering across naive/aware database timestamps. Full CI, PostgreSQL integration, frontend TypeScript/production build, container builds and deployed runtime verification remain part of the consolidated end-of-development validation. No runtime test or deployment is claimed in this phase increment.