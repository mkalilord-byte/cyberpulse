"""Deterministic quality assessment and deduplication for correlation evidence.

Scores are analyst review aids, not probabilities or incident confidence.
"""
from datetime import datetime, timezone
import math


def _parse_timestamp(value):
    if not value:
        return None
    if isinstance(value, datetime):
        stamp = value
    else:
        try:
            stamp = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        except (TypeError, ValueError):
            return None
    if stamp.tzinfo is None:
        stamp = stamp.replace(tzinfo=timezone.utc)
    return stamp.astimezone(timezone.utc)


def _finite_confidence(value):
    """Return a bounded finite confidence, or None for absent/malformed input."""
    if value is None:
        return None
    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    if not math.isfinite(number):
        return None
    return max(0.0, min(100.0, number))


def assess_correlation_quality(edge, now=None):
    """Assess quality only for persisted CyberPulse correlations.

    Contextual ATT&CK, explicit-CVE and malware-label edges remain unscored.
    """
    family = str(edge.get("family") or "unknown")
    if family != "stored_correlation":
        return {
            "score": None,
            "band": "context_only",
            "assessed": False,
            "reasons": ["This evidence class is contextual and has no incident-confidence score."],
        }

    reasons = []
    confidence = _finite_confidence(edge.get("confidence"))
    if confidence is None:
        confidence_component = 50.0
        reasons.append("Recorded correlation confidence is missing or invalid; neutral component used.")
    else:
        confidence_component = confidence
        reasons.append("Includes the correlation engine's recorded heuristic confidence.")

    evidence = str(edge.get("evidence") or "").strip()
    evidence_component = 100.0 if len(evidence) >= 80 else 60.0 if evidence else 0.0
    if not evidence:
        reasons.append("No explanatory evidence text is stored.")
    elif len(evidence) < 80:
        reasons.append("Evidence text is brief; analyst review is recommended.")

    provenance = str(edge.get("provenance") or "").strip()
    provenance_component = 100.0 if provenance else 0.0
    if not provenance:
        reasons.append("Source record provenance is missing.")

    stamp = _parse_timestamp(edge.get("recorded_at"))
    current = _parse_timestamp(now) if now is not None else datetime.now(timezone.utc)
    if current is None:
        current = datetime.now(timezone.utc)
    if stamp is None:
        recency_component = 50.0
        reasons.append("Observation timestamp is unavailable; recency is neutral.")
    else:
        age_days = max(0.0, (current - stamp).total_seconds() / 86400.0)
        recency_component = 100.0 if age_days <= 7 else 75.0 if age_days <= 30 else 50.0 if age_days <= 90 else 25.0
        reasons.append("Recency component reflects observation age, not whether the relationship remains valid.")

    score = round(
        confidence_component * 0.60
        + evidence_component * 0.15
        + provenance_component * 0.10
        + recency_component * 0.15,
        1,
    )
    band = "strong_review_candidate" if score >= 75 else "moderate_review_candidate" if score >= 55 else "weak_review_candidate"
    return {
        "score": score,
        "band": band,
        "assessed": True,
        "components": {
            "recorded_confidence": round(confidence_component, 1),
            "evidence_detail": evidence_component,
            "provenance": provenance_component,
            "recency": recency_component,
        },
        "reasons": reasons,
        "interpretation": "Heuristic evidence-quality ranking for analyst review; not a probability, truth score or incident confirmation.",
    }


def deduplicate_correlation_edges(edges):
    """Collapse repeated edges without discarding observation count or provenance."""
    grouped = {}
    for edge in edges:
        source, target = sorted((str(edge.get("source") or ""), str(edge.get("target") or "")))
        key = (source, target, str(edge.get("family") or ""), str(edge.get("type") or ""))
        current = grouped.get(key)
        if current is None:
            current = dict(edge)
            current["observation_count"] = 1
            current["observation_ids"] = [edge.get("id")] if edge.get("id") else []
            grouped[key] = current
            continue
        current["observation_count"] += 1
        if edge.get("id"):
            current["observation_ids"].append(edge["id"])
        old_conf = _finite_confidence(current.get("confidence"))
        new_conf = _finite_confidence(edge.get("confidence"))
        if new_conf is not None and (old_conf is None or new_conf > old_conf):
            current["confidence"] = new_conf
            current["evidence"] = edge.get("evidence") or current.get("evidence")
            current["provenance"] = edge.get("provenance") or current.get("provenance")
        elif old_conf is None and current.get("confidence") is not None:
            current["confidence"] = None
        old_stamp = _parse_timestamp(current.get("recorded_at"))
        new_stamp = _parse_timestamp(edge.get("recorded_at"))
        if new_stamp and (old_stamp is None or new_stamp > old_stamp):
            current["recorded_at"] = edge.get("recorded_at")
    result = list(grouped.values())
    result.sort(key=lambda item: (-item["observation_count"], str(item.get("source")), str(item.get("target"))))
    return result


def summarize_campaign_evidence(edges):
    """Summarize evidence quality for a connected investigative lead."""
    unique_edges = deduplicate_correlation_edges(edges)
    assessments = [assess_correlation_quality(edge) for edge in unique_edges]
    assessed = [item for item in assessments if item["assessed"]]
    scores = [item["score"] for item in assessed if item["score"] is not None]
    weak = sum(1 for item in assessed if item["band"] == "weak_review_candidate")
    contextual = len(assessments) - len(assessed)
    average = round(sum(scores) / len(scores), 1) if scores else None
    if not scores:
        classification = "context_only"
    elif average >= 75 and weak == 0:
        classification = "stronger_evidence_review"
    elif average >= 55:
        classification = "mixed_evidence_review"
    else:
        classification = "weak_evidence_review"
    return {
        "classification": classification,
        "raw_edge_count": len(edges),
        "unique_edge_count": len(unique_edges),
        "duplicate_observations_collapsed": max(0, len(edges) - len(unique_edges)),
        "assessed_correlation_count": len(assessed),
        "weak_correlation_count": weak,
        "context_only_edge_count": contextual,
        "average_quality_score": average,
        "interpretation": "Evidence-quality summary for an investigative lead; it does not confirm a campaign, incident, common operator or attribution.",
    }
