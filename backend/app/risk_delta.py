"""Compare consecutive Strategic Cyber Risk snapshots without inventing deltas.

Only two assessed scores are comparable. Missing or insufficient evidence is
represented as a state transition, never coerced to zero.
"""
import json
import math
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Query
from sqlalchemy import text
from sqlalchemy.orm import Session

from .db import SessionLocal

router = APIRouter(prefix="/api/strategic-risk", tags=["Strategic Cyber Risk Intelligence"])


def _db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def _payload(value):
    if isinstance(value, dict):
        return value
    if isinstance(value, str):
        try:
            parsed = json.loads(value)
            return parsed if isinstance(parsed, dict) else {}
        except (TypeError, ValueError):
            return {}
    return {}


def _number(value):
    try:
        result = float(value)
        return result if math.isfinite(result) and 0 <= result <= 100 else None
    except (TypeError, ValueError):
        return None


def _assessed(item):
    return _number(item.get("score")) is not None and item.get("assessment_status", "assessed") == "assessed"


def _identity(kind, item):
    if kind == "organizations":
        key = item.get("slug") or item.get("id")
    elif kind == "countries":
        key = item.get("code") or item.get("id")
    else:
        key = item.get("name") or item.get("id")
    return str(key).strip().casefold() if key else None


def _entity_delta(kind, before, after):
    before_score = _number(before.get("score")) if before else None
    after_score = _number(after.get("score")) if after else None
    before_assessed = bool(before) and _assessed(before)
    after_assessed = bool(after) and _assessed(after)

    if before is None:
        # Snapshot lists may be capped; absence is not proof an entity disappeared.
        status = "newly_listed" if after_assessed else "newly_listed_unassessed"
    elif after is None:
        status = "not_in_current_snapshot"
    elif not before_assessed and after_assessed:
        status = "newly_assessed"
    elif before_assessed and not after_assessed:
        status = "no_longer_assessed"
    elif before_assessed and after_assessed:
        status = "changed" if before_score != after_score else "unchanged"
    else:
        status = "still_unassessed"

    delta = round(after_score - before_score, 1) if before_assessed and after_assessed else None
    direction = (
        "increased" if delta is not None and delta > 0
        else "decreased" if delta is not None and delta < 0
        else "stable" if delta == 0
        else "not_comparable"
    )
    before_events = (before or {}).get("event_count", (before or {}).get("mention_count", (before or {}).get("total_events")))
    after_events = (after or {}).get("event_count", (after or {}).get("mention_count", (after or {}).get("total_events")))
    try:
        event_delta = int(after_events) - int(before_events) if before_events is not None and after_events is not None else None
    except (TypeError, ValueError):
        event_delta = None

    return {
        "entity_type": {"organizations": "organization", "countries": "country", "sectors": "sector", "global": "global"}.get(kind, kind),
        "name": (after or before).get("name"),
        "identity": _identity(kind, after or before),
        "status": status,
        "direction": direction,
        "previous_score": before_score if before_assessed else None,
        "current_score": after_score if after_assessed else None,
        "score_delta": delta,
        "previous_coverage": (before or {}).get("coverage"),
        "current_coverage": (after or {}).get("coverage"),
        "event_count_delta": event_delta,
        "previous_level": (before or {}).get("level"),
        "current_level": (after or {}).get("level"),
        "risk_signal_events": (after or {}).get("risk_signal_events"),
    }


def compare_snapshots(previous, current, limit=10):
    """Build deterministic global and entity-level changes from two snapshots."""
    previous = _payload(previous)
    current = _payload(current)
    before_global = previous.get("global") or {}
    after_global = current.get("global") or {}
    global_delta = _entity_delta("global", before_global, after_global)
    global_delta["entity_type"] = "global"

    changes = []
    for kind in ("organizations", "countries", "sectors"):
        before_items = {
            _identity(kind, item): item
            for item in previous.get(kind, [])
            if isinstance(item, dict) and _identity(kind, item)
        }
        after_items = {
            _identity(kind, item): item
            for item in current.get(kind, [])
            if isinstance(item, dict) and _identity(kind, item)
        }
        for identity in sorted(set(before_items) | set(after_items)):
            changes.append(_entity_delta(kind, before_items.get(identity), after_items.get(identity)))

    comparable = [item for item in changes if item["score_delta"] is not None]
    increases = sorted(
        (item for item in comparable if item["score_delta"] > 0),
        key=lambda item: (-item["score_delta"], item["name"] or ""),
    )
    decreases = sorted(
        (item for item in comparable if item["score_delta"] < 0),
        key=lambda item: (item["score_delta"], item["name"] or ""),
    )
    transitions = [item for item in changes if item["status"] not in {"unchanged", "changed"}]
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "previous_generated_at": previous.get("generated_at"),
        "current_generated_at": current.get("generated_at"),
        "comparison_available": True,
        "global": global_delta,
        "summary": {
            "entities_compared": len(comparable),
            "entities_increased": len(increases),
            "entities_decreased": len(decreases),
            "entities_unchanged": sum(1 for item in comparable if item["score_delta"] == 0),
            "assessment_transitions": len(transitions),
            "newly_listed": sum(1 for item in changes if item["status"] in {"newly_listed", "newly_listed_unassessed"}),
            "not_in_current_snapshot": sum(1 for item in changes if item["status"] == "not_in_current_snapshot"),
            "newly_assessed": sum(1 for item in changes if item["status"] == "newly_assessed"),
            "no_longer_assessed": sum(1 for item in changes if item["status"] == "no_longer_assessed"),
            "unassessed_entities_are_not_scored_as_zero": True,
            "snapshot_list_absence_is_not_treated_as_entity_disappearance": True,
        },
        "largest_increases": increases[:limit],
        "largest_decreases": decreases[:limit],
        "assessment_transitions": transitions[:limit],
        "methodology": (
            "Score deltas are calculated only when both snapshots contain a finite 0–100 assessed score. "
            "Newly listed or absent entities are reported as snapshot-list transitions (lists may be capped), "
            "not as proof of real-world appearance or disappearance. Insufficient-evidence scores are never "
            "treated as zero-risk. Changes are heuristic public-intelligence signals, not confirmed incidents, "
            "probabilities, or proof of compromise."
        ),
    }


@router.get("/delta")
def strategic_risk_delta(
    limit: int = Query(10, ge=1, le=50),
    db: Session = Depends(_db),
):
    """Compare the two latest persisted snapshots."""
    rows = db.execute(text(
        "SELECT generated_at, payload FROM strategic_risk_snapshots "
        "ORDER BY generated_at DESC LIMIT 2"
    )).all()
    if not rows:
        return {
            "comparison_available": False,
            "reason": "No strategic risk snapshots have been persisted yet.",
            "required_snapshots": 2,
            "available_snapshots": 0,
        }
    if len(rows) < 2:
        payload = _payload(rows[0].payload)
        return {
            "comparison_available": False,
            "reason": "A second strategic risk snapshot is required to calculate deltas.",
            "required_snapshots": 2,
            "available_snapshots": 1,
            "current_generated_at": payload.get("generated_at") or (
                rows[0].generated_at.isoformat() if rows[0].generated_at else None
            ),
        }
    previous = _payload(rows[1].payload)
    current = _payload(rows[0].payload)
    result = compare_snapshots(previous, current, limit=limit)
    result["snapshot_ids"] = {"previous": None, "current": None}
    return result
