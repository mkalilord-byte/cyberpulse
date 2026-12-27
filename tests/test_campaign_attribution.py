from app.campaign_attribution import assess_attribution_confidence


def make_graph(event_count=0, ioc_count=0, source_count=1, confidence=80):
    actor = {"id": "attack:actor-1", "kind": "actor", "name": "Test Actor"}
    nodes = {actor["id"]: actor}
    edges = []
    source_names = [f"Feed {index}" for index in range(source_count)]
    for index in range(event_count):
        node_id = f"event:{index}"
        nodes[node_id] = {"id": node_id, "kind": "event", "source": source_names[index % len(source_names)]}
        edges.append({"id": index + 1, "source": actor["id"], "target": node_id,
                      "confidence": confidence, "type": "actor-telemetry"})
    for index in range(ioc_count):
        node_id = f"ioc:{index}"
        nodes[node_id] = {"id": node_id, "kind": "ioc", "source": source_names[index % len(source_names)]}
        edges.append({"id": event_count + index + 1, "source": actor["id"], "target": node_id,
                      "confidence": confidence, "type": "actor-telemetry"})
    return actor, edges, nodes


def test_strong_candidate_requires_multiple_events_iocs_and_sources():
    actor, edges, nodes = make_graph(event_count=2, ioc_count=2, source_count=2, confidence=90)
    result = assess_attribution_confidence(actor, edges, nodes)

    assert result["level"] == "strong_review_candidate"
    assert result["score"] == 81
    assert result["distinct_event_count"] == 2
    assert result["distinct_ioc_count"] == 2
    assert result["source_diversity"] == 2
    assert "not a probability" in result["interpretation"]


def test_single_source_evidence_cannot_become_moderate_or_strong():
    actor, edges, nodes = make_graph(event_count=3, ioc_count=3, source_count=1, confidence=100)
    result = assess_attribution_confidence(actor, edges, nodes)

    assert result["level"] == "weak_review_candidate"
    assert result["source_diversity"] == 1


def test_contextual_actor_relationships_do_not_count_as_direct_telemetry():
    actor, _, nodes = make_graph()
    nodes["attack:campaign-1"] = {"id": "attack:campaign-1", "kind": "campaign"}
    contextual = [{"id": "stix:1", "source": actor["id"], "target": "attack:campaign-1",
                   "confidence": None, "type": "ATT&CK uses"}]

    result = assess_attribution_confidence(actor, contextual, nodes)

    assert result["assessed"] is False
    assert result["score"] is None
    assert result["level"] == "unassessed"


def test_invalid_confidence_is_ignored_and_scores_remain_bounded():
    actor, edges, nodes = make_graph(event_count=2, ioc_count=2, source_count=2, confidence=120)
    edges[0]["confidence"] = float("nan")
    result = assess_attribution_confidence(actor, edges, nodes)

    assert result["mean_recorded_correlation_confidence"] is None
    assert result["score"] == 72
    assert 0 <= result["score"] <= 100


def test_missing_direct_evidence_is_unassessed():
    actor, _, nodes = make_graph()
    result = assess_attribution_confidence(actor, [], nodes)

    assert result["assessed"] is False
    assert result["score"] is None
    assert result["level"] == "unassessed"
