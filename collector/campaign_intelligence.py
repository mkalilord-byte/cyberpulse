"""Safe presentation helpers for campaign-to-actor review context."""


def index_actor_context(items):
    """Index attribution assessments by graph cluster; never treat context as campaign proof."""
    indexed = {}
    for item in items or []:
        if not isinstance(item, dict):
            continue
        cluster_id = item.get("cluster_id")
        actor = item.get("actor")
        assessment = item.get("attribution_assessment")
        if not cluster_id or not isinstance(actor, dict) or not isinstance(assessment, dict):
            continue
        indexed.setdefault(str(cluster_id), []).append({
            "actor_id": actor.get("id"),
            "actor_name": str(actor.get("name") or "Unspecified ATT&CK actor")[:300],
            "reference": actor.get("reference"),
            "status": item.get("status") or "context_only",
            "score": assessment.get("score"),
            "level": assessment.get("level") or "unassessed",
            "interpretation": assessment.get("interpretation") or "",
        })
    for entries in indexed.values():
        entries.sort(key=lambda entry: (
            entry["score"] is not None, entry["score"] or -1
        ), reverse=True)
    return indexed


def actor_context_note(entries):
    """Compact Telegram-safe wording that explicitly avoids attribution claims."""
    if not entries:
        return ""
    labels = []
    for entry in entries[:3]:
        score = entry.get("score")
        score_text = "unassessed" if score is None else f"{score}/100"
        labels.append(f'{entry.get("actor_name", "Unspecified actor")} ({score_text})')
    return (
        "Related ATT&CK actor context for analyst review: "
        + "; ".join(labels)
        + ". This context is not a finding that the actor conducted this activity."
    )
