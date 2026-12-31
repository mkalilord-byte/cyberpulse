# Phase 18 — Continuous Risk Posture & Remediation Effectiveness

## Objective
Measure external attack-surface risk over successive collector cycles and distinguish work completed from remediation outcomes that have been independently verified by an analyst.

## Continuous snapshots
The collector records a global snapshot and one snapshot per organization after the external exposure assessment. Each snapshot contains:
- Latest risk score, risk band, confidence and coverage for every monitored asset with a current assessment.
- Asset inventory, assessed/critical/high counts and mean coverage.
- Open and overdue response cases.
- Planned and completed actions, completed actions awaiting verification, verified actions and actions explicitly found ineffective.

A missing assessment is not a zero-risk asset. A snapshot with no assessed assets has a null risk score. History is retained for the most recent 180 snapshots per scope.

## Comparability and trend
Two snapshots are compared only on the exact intersection of asset IDs that have a numeric risk score in both snapshots. The API reports the matched-asset count plus assets added and removed. The risk delta is current minus previous:
- Negative: observed exposure-risk reduction.
- Positive: observed exposure-risk increase.
- Zero: stable.
- No common assessed assets: not comparable; no delta is manufactured.

This is an observational trend. It does not prove that a particular remediation caused a score change. Coverage and inventory changes remain visible.

## Verified remediation effectiveness
Response case actions gain verification state:
- `not_assessed`: no independent outcome verification has been recorded.
- `verified`: the analyst recorded evidence that the remediation outcome was verified.
- `ineffective`: the analyst recorded that the completed action did not achieve the intended result.

Only completed remediation or containment actions may be verified or marked ineffective, and a non-empty evidence note is mandatory. Triage, analysis and investigation tasks are excluded from remediation-effectiveness metrics. Each decision is written to the response-case activity audit trail. The effectiveness percentage is verified / (verified + ineffective); completed but unverified actions are reported separately and excluded from the denominator.

## API
- `GET /api/risk-posture/summary` — latest global and organization snapshots with comparisons and verification metrics.
- `GET /api/risk-posture/history?limit=30` — global history.
- `GET /api/risk-posture/history?organization=ORG&limit=30` — organization history.
- `GET /api/risk-posture/assets/{asset_id}?limit=30` — per-asset risk-score history.
- `POST /api/response-cases/{case_id}/actions/{action_id}/verify` — record `verified` or `ineffective` outcome with evidence note.

Snapshots are automatic after each collector cycle's passive exposure assessment. Verification writes require the existing `RESPONSE_CASES_WRITE_TOKEN`; no additional secret is introduced.

## Methodology and limitations
The global and organization exposure scores are arithmetic means of the latest per-asset risk assessments in the scope, not financial loss estimates or compromise probabilities. Trend deltas use only the shared assessed asset set. They are observational and may reflect new intelligence, source changes, or assessment-model changes as well as control outcomes.

A completed task is not treated as effective unless an analyst records verification evidence. CyberPulse does not execute patching, blocking, containment, external ticket creation or changes to monitored assets.
