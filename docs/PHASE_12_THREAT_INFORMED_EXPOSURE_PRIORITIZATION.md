# Phase 12 — Threat-informed Exposure Prioritization

## Objective
Turn the passive external asset inventory from Phase 11 into a transparent, evidence-weighted triage queue. The engine correlates provider-observed asset context with CyberPulse vulnerability, IOC and ATT&CK intelligence. It does not actively scan assets and does not claim that a CVE affects a specific service version unless an authoritative source establishes that fact.

## Assessment dimensions
Each bounded assessment uses the following components:
- **CVSS (0–30 points):** highest matched CVSS score, scaled linearly from 0 to 10.
- **EPSS (0–20 points):** highest matched EPSS score, scaled from 0 to 1.
- **CISA KEV (25 points):** applied when a matched vulnerability record has a KEV date.
- **Exploit reference (5 points):** applied for an Exploit-DB reference only when no KEV match exists. This is not proof of exploitation in the wild.
- **Passive service exposure (10 points):** applied when a service asset or passive port observation exists.
- **IOC reputation (0–10 points):** maximum reputation score among exact asset/domain/IP IOC matches, scaled from 0 to 100.
- **ATT&CK context (5 points):** applied when one or more exact IOC correlations link to stored ATT&CK actor, campaign, malware or tool objects.

The total is capped at 100. Components are exposed in API responses and dashboard details. This is a prioritization heuristic, not a probability, vulnerability verdict, exploitability proof or replacement for CVSS/EPSS.

## Evidence coverage and confidence
Four dimensions are tracked: matched vulnerability intelligence, passive service exposure, exact IOC overlap, and ATT&CK correlation context.
- Coverage is the percentage of these dimensions with evidence.
- With zero assessed dimensions, the band is `insufficient_evidence`; this must never be interpreted as low risk.
- Below 50% coverage, the result is `provisional`.
- At 50% or greater, score bands are `low`, `moderate`, `high` and `critical`.
- Confidence is bounded and scaled by source confidence and the number of assessed dimensions.

Missing provider data or missing IOC/CVE matches are not evidence that an asset is safe.

## Persistence and APIs
Alembic revision `20261230_0007` adds `external_surface_assessments`, a fingerprint-deduplicated assessment history table linked to external surface assets. The latest score is also reflected in the asset inventory's `risk_score` field.

- `GET /api/surface/prioritization` — latest assessment per asset, ordered by score, with optional organization and risk-band filters.
- `GET /api/surface/assets/{asset_id}/assessment` — latest assessment and component evidence.
- `GET /api/surface/assets/{asset_id}` — now includes the latest assessment.
- `GET /api/surface/summary` — assessment snapshot count and latest per-asset risk-band totals.

The collector assesses at most 2,000 assets per cycle by default (hard cap 5,000), using batched CVE, IOC and ATT&CK lookups. Domain/hostname IOC matching is case-normalized. Identical assessment evidence is fingerprint-deduplicated; changes in evidence or score create a new history record.

## Operational sequence
The collector runs passive Phase 11 inventory collection first, then exposure prioritization, then Phase 10 watchlist monitoring and shared alert delivery. No new active network interaction is introduced.

## Limitations
- Shodan CVE references are matched by CVE identifier to CyberPulse vulnerability records. This does not prove that the exact observed product/version is vulnerable.
- Passive ports and service banners may be historical and do not prove current reachability.
- IOC reputation and ATT&CK links are contextual intelligence; they do not prove compromise or attribution of the asset.
- A low score or insufficient coverage is not a security certification.
- Provider coverage, freshness, quotas and outages affect assessment completeness.
- Human validation remains necessary before remediation or incident-response decisions.
