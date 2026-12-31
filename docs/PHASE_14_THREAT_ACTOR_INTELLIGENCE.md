# Phase 14 – Threat Actor Intelligence & Attribution

## Goal
Deliver analyst-ready profiles for MITRE ATT&CK intrusion sets by combining published framework context with separately identified, locally observed CyberPulse telemetry.

## Sprint A – Actor profile catalog
Read active, non-revoked ATT&CK intrusion-set objects as canonical actor profiles. Expose identifiers, names, aliases, descriptions, URLs and source version without maintaining a duplicate actor catalog.

## Sprint B – Framework relationship mapping
Resolve documented STIX relationships to campaigns, malware, tools and ATT&CK techniques. Preserve relationship type, object ID and official reference. Framework links are shown as published context and never scored as incident evidence.

## Sprint C – Telemetry and attribution review
Find only persisted CyberPulse correlation rows whose attack_object_id explicitly references the actor's intrusion-set record. Reuse the conservative attribution evidence assessor; expose score, level, reasons, source diversity and direct record counts. The score is a bounded evidence-strength heuristic for analyst review, not a probability or confirmation.

## Sprint D – Activity timeline and evidence
Expose directly linked event and IOC records, source labels, timestamps, URLs and stored correlation evidence. Missing links remain unassessed; they are not treated as negative findings.

## Sprint E – Intelligence Graph integration
Add actor-to-event and actor-to-IOC graph edges only for explicit stored telemetry correlations. Preserve separate ATT&CK framework edges and evidence provenance.

## Sprint F – Threat Actor Intelligence workspace
Add a dedicated navigation view with search, review-level filtering, actor summaries, relationship groups, telemetry details, reasons, limitations and a time-ordered activity view.

## Sprint G – Tests and documentation
Add deterministic unit tests for assessed and unassessed cases, retain existing attribution safeguards, and document API semantics.

## API
- GET /api/actor-intel/overview
- GET /api/actor-intel/actors?q=&level=&limit=&offset=
- GET /api/actor-intel/actors/{stix_id_or_attack_external_id}

## Important limitations
A direct stored correlation is still a lead and can be erroneous. Framework relationships, shared infrastructure, malware labels and temporal overlap are context only. Profiles cover locally ingested ATT&CK data and cannot establish global actor activity.
