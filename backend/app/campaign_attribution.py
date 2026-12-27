"""Conservative actor-attribution evidence scoring for campaign investigations.

Scores rank evidence for analyst review. They are not probabilities, proof of
responsibility, or confirmation that an actor operated a campaign.
"""
from collections import Counter


def assess_attribution_confidence(actor, evidence_edges, nodes):
    """Assess only direct stored telemetry correlations to an ATT&CK actor.

    ATT&CK/STIX relationships and shared-infrastructure projections must not be
    passed as direct evidence. The API route filters those edge classes.
    """
    actor_id = str(actor.get("id") or "")
    direct = []
    for edge in evidence_edges or []:
        source = str(edge.get("source") or "")
        target = str(edge.get("target") or "")
        if actor_id not in {source, target}:
            continue
        other_id = target if source == actor_id else source
        other = (nodes or {}).get(other_id)
        if not other or other.get("kind") not in {"event", "vulnerability", "ioc"}:
            continue
        direct.append((edge, other))

    event_ids = {
        str(node.get("id")) for _, node in direct
        if node.get("kind") in {"event", "vulnerability"}
    }
    ioc_ids = {
        str(node.get("id")) for _, node in direct if node.get("kind") == "ioc"
    }
    source_names = set()
    for _, node in direct:
        for value in str(node.get("source") or "").split("|"):
            value = value.strip()
            if value:
                source_names.add(value.casefold())

    confidences = []
    for edge, _ in direct:
        try:
            value = float(edge.get("confidence"))
        except (TypeError, ValueError, OverflowError):
            continue
        if 0 <= value <= 100:
            confidences.append(value)

    event_points = min(len(event_ids), 2) * 18
    ioc_points = min(len(ioc_ids), 3) * 10
    source_points = min(len(source_names), 3) * 8
    correlation_points = round((sum(confidences) / len(confidences)) * 0.10) if confidences else 0
    score = min(100, event_points + ioc_points + source_points + correlation_points)

    reasons = []
    if event_ids:
        reasons.append(f"{len(event_ids)} distinct event records are directly correlated with this actor.")
    else:
        reasons.append("No direct event-to-actor correlation is available.")
    if ioc_ids:
        reasons.append(f"{len(ioc_ids)} distinct IOC records are directly correlated with this actor.")
    else:
        reasons.append("No direct IOC-to-actor correlation is available.")
    if source_names:
        reasons.append(f"Evidence spans {len(source_names)} distinct source labels.")
    else:
        reasons.append("Source diversity cannot be established.")
    if confidences:
        reasons.append("Recorded correlation confidence contributes a bounded supporting component.")
    else:
        reasons.append("No valid recorded correlation confidence is available.")

    if not direct:
        level = "unassessed"
    elif score >= 75 and len(event_ids) >= 2 and len(ioc_ids) >= 2 and len(source_names) >= 2:
        level = "strong_review_candidate"
    elif score >= 50 and (len(event_ids) >= 1 or len(ioc_ids) >= 2) and len(source_names) >= 2:
        level = "moderate_review_candidate"
    elif score >= 25:
        level = "weak_review_candidate"
    else:
        level = "insufficient_evidence"

    return {
        "score": score if direct else None,
        "level": level,
        "assessed": bool(direct),
        "direct_correlation_count": len(direct),
        "distinct_event_count": len(event_ids),
        "distinct_ioc_count": len(ioc_ids),
        "source_diversity": len(source_names),
        "mean_recorded_correlation_confidence": round(sum(confidences) / len(confidences), 1) if confidences else None,
        "reasons": reasons,
        "interpretation": (
            "Evidence-strength heuristic for analyst review; not a probability, proof of responsibility, "
            "or confirmation that this actor operated the campaign."
        ),
        "exclusions": [
            "Published ATT&CK/STIX relationships are contextual knowledge, not incident attribution.",
            "Shared infrastructure is not actor-specific proof and contributes no attribution points.",
            "Temporal proximity and malware-family labels alone do not establish actor ownership.",
        ],
    }
