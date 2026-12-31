# Phase 13 – Intelligence Graph & Relationship Engine

## Scope
Create a unified, evidence-backed graph across IOC, malware, events, CVEs, MITRE ATT&CK objects and relationships, and externally observed assets.

## Sprint A – Unified data model
PostgreSQL graph node, edge and snapshot tables. Deterministic identifiers prevent duplicate nodes and edges. Source records remain the source of truth.

## Sprint B – Relationship engine
Build relationships from explicit ATT&CK STIX relationships, IOC malware fields, exact CVE mentions, existing CyberPulse correlations and exact asset/IOC matches. No fuzzy attribution is promoted to fact.

## Sprint C – Evidence and confidence
Every edge carries evidence records, source labels and bounded confidence. Confidence is an evidence-strength indicator, not probability. Ambiguous co-occurrence is not treated as proof.

## Sprint D – Historical graph
Track first_seen/last_seen and active state for nodes and edges. Persist a snapshot after each graph refresh with source counts. Inactive records are retained for historical review.

## Sprint E – Graph API
GET /api/knowledge-graph/graph supports q and limit. GET /api/knowledge-graph/history returns graph refresh snapshots. Graph refreshes are built from source-of-truth tables.

## Sprint F – Graph Explorer
The existing Graph Explorer consumes the unified API and retains node filtering, selection, relationship evidence inspection and source references.

## Sprint G – Integration
Connects IOC, event, CVE, ATT&CK, malware, campaign, actor and external asset records. Existing navigation shortcuts to the graph continue to work.

## Operational notes
Graph generation is bounded to 5,000 records per source family and response limits are capped. This is an analytical graph, not an attribution engine. Review evidence before operational action.
