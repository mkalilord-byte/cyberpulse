"""Coverage-aware strategic risk delta calculations.

Scores are heuristic indices, not probabilities. A missing/unassessed entity is
never converted to zero and a new entity only establishes a baseline.
"""
import math
import re


def _number(value):
    try:
        result = float(value)
        return result if math.isfinite(result) and 0 <= result <= 100 else None
    except (TypeError, ValueError):
        return None


def _coverage(value):
    try:
        result = float(value)
        return result if math.isfinite(result) and 0 <= result <= 100 else 0.0
    except (TypeError, ValueError):
        return 0.0


def _slug(value):
    return re.sub(r"[^a-z0-9]+", "-", str(value or "").casefold()).strip("-")[:120]


def risk_entities(snapshot):
    """Extract stable global, organization, country and sector score identities."""
    if not isinstance(snapshot, dict):
        return {}
    result = {}

    def add(key, kind, name, item):
        score = _number(item.get("score"))
        if score is None:
            return
        result[key] = {
            "entity_key": key,
            "entity_type": kind,
            "entity_name": str(name or kind)[:500],
            "score": round(score, 1),
            "coverage": _coverage(item.get("coverage")),
            "level": str(item.get("level") or "unassessed"),
            "risk_signal_events": int(item.get("risk_signal_events") or 0),
            "event_count": int(item.get("event_count") or item.get("mention_count") or item.get("total_events") or 0),
        }

    add("global", "global", "Global Cyber Risk", snapshot.get("global") or {})
    for kind, field, key_field in (
        ("organization", "organizations", "slug"),
        ("country", "countries", "code"),
        ("sector", "sectors", "name"),
    ):
        for item in snapshot.get(field) or []:
            if not isinstance(item, dict):
                continue
            identity = item.get(key_field) or item.get("name")
            slug = _slug(identity)
            if slug:
                add(kind + ":" + slug, kind, item.get("name") or identity, item)
    return result


def compare_risk_snapshots(previous, current, threshold=8.0, min_coverage=20.0,
                           alert_decreases=False):
    """Compare two snapshots and return deltas; no baseline means no alert."""
    before = risk_entities(previous)
    after = risk_entities(current)
    threshold = max(0.0, float(threshold))
    min_coverage = max(0.0, min(100.0, float(min_coverage)))
    changes = []
    for key, latest in after.items():
        prior = before.get(key)
        if not prior:
            changes.append({**latest, "previous_score": None, "delta": None,
                            "direction": "baseline", "alert": False,
                            "alert_delta": None})
            continue
        delta = round(latest["score"] - prior["score"], 1)
        enough_coverage = min(prior["coverage"], latest["coverage"]) >= min_coverage
        direction = "increased" if delta > 0 else "decreased" if delta < 0 else "stable"
        changes.append({
            **latest,
            "previous_score": prior["score"],
            "previous_coverage": prior["coverage"],
            "delta": delta,
            "direction": direction,
            "alert": bool(enough_coverage and (
                delta >= threshold or (alert_decreases and delta <= -threshold)
            )),
            "alert_delta": delta,
            "coverage_eligible": enough_coverage,
        })
    return sorted(changes, key=lambda x: (
        x["alert"], abs(x["delta"] or 0), x["score"]
    ), reverse=True)
