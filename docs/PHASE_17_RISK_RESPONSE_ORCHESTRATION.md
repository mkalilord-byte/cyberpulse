# Phase 17 — Risk Response & Remediation Orchestration

## Objective
Turn Phase 16 asset-to-threat evidence into analyst-owned response cases, prioritized work plans and an auditable activity history. A case is a workflow record; it is not an incident declaration, compromise verdict or automated remediation command.

## Case lifecycle
- `open` — created from an external-surface asset and a point-in-time Phase 16 evidence snapshot.
- `triaged` — an analyst has reviewed the available evidence.
- `in_progress` — investigation or approved remediation work is underway.
- `pending_approval` — an approval gate is outstanding.
- `mitigated` — remediation or mitigation outcome has been verified by the operator.
- `accepted_risk` — a documented risk-acceptance decision has been made.
- `closed` — the response case is closed; it may be reopened to `in_progress`.

Closing a case or accepting risk requires a note. State changes, assignments, priority changes, action updates, approvals and analyst notes are recorded in an append-only activity table.

## Suggested action plans
The case creation workflow snapshots the current Phase 16 evidence and creates a bounded checklist:
- CVE links produce applicability validation, CVSS/EPSS/KEV review and a proposed remediation-change task.
- IOC links produce indicator/context validation, telemetry-preservation guidance and a proposed containment-review task.
- Event, malware, tool, actor and campaign context produce a source review task; these links are not attribution.
- Cases without supported evidence produce an inventory-coverage review, not a low-risk verdict.
- All plans include outcome verification and exposure reassessment.

Tasks requiring approval cannot be moved to in-progress or completed until an analyst records an explicit approval and note. Approval records are governance controls only; they do not execute external changes.

## API
- `GET /api/response-cases/summary` — case totals, lifecycle and priority counts, overdue count, and write-enabled state.
- `GET /api/response-cases` — searchable and filterable case queue with pagination.
- `GET /api/response-cases/{case_id}` — evidence snapshot, action plan and activity history.
- `POST /api/response-cases/from-asset/{asset_id}` — create a case from the current Phase 16 asset report.
- `PATCH /api/response-cases/{case_id}` — update lifecycle, priority, owner, due date and description.
- `PATCH /api/response-cases/{case_id}/actions/{action_id}` — update action, approval, assignee, due date and outcome.
- `POST /api/response-cases/{case_id}/activities` — append an analyst note.

Writes require a separately configured `RESPONSE_CASES_WRITE_TOKEN` sent in `X-Response-Cases-Token`. An optional `X-Response-Actor` value is stored as an operator-supplied audit label; it is not an authenticated user identity.

## Persistence and safety
Alembic revision `20261231_0010` adds `response_cases`, `response_case_actions` and `response_case_activity`. Case evidence is a point-in-time snapshot; it does not silently change when new intelligence arrives. The activity table is append-only through the API. No collector network activity is added.

CyberPulse never patches assets, blocks indicators, disables accounts, changes firewall rules, opens third-party tickets or executes containment. Such activities remain operator-owned tasks outside the application. Recommendations require human validation and applicable organizational change approval.
