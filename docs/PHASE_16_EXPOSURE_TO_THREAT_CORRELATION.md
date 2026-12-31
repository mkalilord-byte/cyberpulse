# Phase 16 — Exposure-to-Threat Correlation

## Objective
Connect administrator-scoped external assets to current CyberPulse threat intelligence using auditable evidence. The feature extends the passive inventory and threat-informed assessment with an analyst-facing cross-asset correlation view.

## Correlation paths
- **Asset → CVE:** exact CVE identifiers explicitly present in passive asset metadata, resolved against stored vulnerability events.
- **Asset → IOC:** case-normalized exact equality between an asset value, root domain, observed hostname or listed hostname and a stored IOC.
- **IOC → event:** an existing `intelligence_correlations` record with the exact matched IOC and an event reference.
- **IOC → malware, tool, actor or campaign:** an existing IOC relationship to a non-revoked, non-deprecated ATT&CK/STIX object.

No fuzzy organization-name matching, inferred product/version matching, generic co-occurrence or active probing is used. Service host extraction is limited to splitting a numeric port suffix from the configured observed value.

## API
- `GET /api/exposure-threat/summary?organization={name}` — total assets, correlated/unmatched counts and link totals by type and triage priority.
- `GET /api/exposure-threat/correlations` — bounded cross-asset results; supports organization, asset type, match type, priority, text query, limit and offset.
- `GET /api/exposure-threat/assets/{asset_id}` — all current evidence links for one monitored asset.

Results include source labels, source URLs where available, record identifiers, confidence indicators, explicit evidence text, key CVE/IOC metrics, and an interpretation statement for each link. The inventory query is capped at 5,000 assets, indicator relationships at 20,000 rows, and API page size at 500.

## Triage semantics
- **Critical:** an exact CVE link in CISA KEV, CVSS ≥ 9.0, or exact IOC overlap with reputation ≥ 95.
- **High:** CVSS ≥ 7.0, EPSS ≥ 0.5, or exact IOC reputation ≥ 75.
- **Moderate:** at least one direct CVE or IOC link without a higher threshold.
- **Contextual:** only stored event/ATT&CK relationships are present.
- **None:** no supported links were found in the current bounded dataset.

Priority is a deterministic triage label, not a probability of compromise, a vulnerability applicability verdict or a security rating. Confidence is an evidence-strength indicator, not a statistical probability.

## Operational and safety boundaries
This phase is read-only and introduces no new collector network activity or database migration. It reuses the configured passive scope and existing intelligence tables. Missing links do not establish that an asset is safe. A CVE identifier does not prove that an observed product/version is affected. IOC overlap does not prove asset ownership or compromise. Actor/campaign links are inherited from stored IOC relationships and must not be interpreted as attribution.

## Validation
Unit tests cover exact CVE matching, exact IOC matching, absence of fuzzy matching, evidence provenance, and exclusion of revoked/deprecated actor records. CI also compiles the backend, runs the test suite, executes PostgreSQL migration smoke checks, builds the frontend and builds the three production container images.
