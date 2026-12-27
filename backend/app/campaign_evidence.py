"""Evidence-quality assessment for observed campaign hypotheses.

Scores describe evidence coverage for analyst triage, never campaign identity,
actor attribution, probability, or operational impact.
"""
from collections import Counter


def assess_campaign_evidence(hypothesis):
    evidence = hypothesis.get("evidence") or []
    signals = hypothesis.get("signals") or []
    entities = hypothesis.get("entities") or []

    signal_counts = Counter(
        str(item.get("key") or item.get("signal") or "unknown")
        for item in signals if isinstance(item, dict)
    )
    source_names = {
        str(item.get("source")).strip().casefold()
        for item in evidence + entities
        if isinstance(item, dict) and item.get("source")
    }
    entity_kinds = Counter(
        str(item.get("kind") or "unknown")
        for item in entities if isinstance(item, dict)
    )
    evidence_items = len([item for item in evidence if isinstance(item, dict)])
    signal_families = len(signal_counts)
    source_diversity = len(source_names)
    entity_count = len(entities)

    coverage_points = min(signal_families, 4) * 12
    source_points = min(source_diversity, 4) * 8
    evidence_points = min(evidence_items, 8) * 3
    entity_points = min(entity_count, 10) * 2
    score = min(100, coverage_points + source_points + evidence_points + entity_points)

    gaps = []
    if signal_families < 3:
        gaps.append("Fewer than three distinct evidence signal families are present.")
    if source_diversity < 2:
        gaps.append("Evidence source diversity is limited or unavailable.")
    if evidence_items < 3:
        gaps.append("Fewer than three inspectable evidence records are available.")
    if entity_count < 4:
        gaps.append("The observed entity set is small.")
    if not entity_kinds.get("event") and not entity_kinds.get("vulnerability"):
        gaps.append("No event or vulnerability entity is represented.")
    if not entity_kinds.get("ioc"):
        gaps.append("No IOC entity is represented.")

    if not signals or not evidence_items:
        level = "insufficient"
    elif score >= 70 and signal_families >= 3 and source_diversity >= 2 and evidence_items >= 4:
        level = "well_corroborated"
    elif score >= 45 and signal_families >= 2 and evidence_items >= 2:
        level = "partially_corroborated"
    else:
        level = "limited"

    return {
        "score": score,
        "level": level,
        "signal_family_count": signal_families,
        "signal_family_counts": dict(sorted(signal_counts.items())),
        "evidence_record_count": evidence_items,
        "source_diversity": source_diversity,
        "entity_count": entity_count,
        "entity_kind_counts": dict(sorted(entity_kinds.items())),
        "gaps": gaps,
        "interpretation": (
            "Evidence coverage heuristic for analyst prioritisation only; "
            "not a probability, campaign confirmation, actor attribution, or risk score."
        ),
        "limitations": [
            "Different source labels do not guarantee independent collection or editorial origin.",
            "Temporal co-occurrence and shared infrastructure are supporting context, not causal proof.",
            "Published ATT&CK campaign references remain contextual and are not matched attribution.",
            "The underlying hypothesis remains ephemeral unless separately persisted by lifecycle processing.",
        ],
    }


def actor_context_by_cluster(attribution_items):
    """Group actor review candidates by graph cluster without promoting context to proof."""
    grouped = {}
    for item in attribution_items or []:
        if not isinstance(item, dict):
            continue
        cluster_id = item.get("cluster_id")
        actor = item.get("actor")
        assessment = item.get("attribution_assessment")
        if not cluster_id or not isinstance(actor, dict) or not isinstance(assessment, dict):
            continue
        grouped.setdefault(str(cluster_id), []).append({
            "actor": {
                "id": actor.get("id"),
                "name": actor.get("name"),
                "reference": actor.get("reference"),
            },
            "status": item.get("status") or "context_only",
            "assessment": assessment,
        })
    for entries in grouped.values():
        entries.sort(key=lambda entry: (
            entry["assessment"].get("score") is not None,
            entry["assessment"].get("score") or -1,
        ), reverse=True)
    return grouped
