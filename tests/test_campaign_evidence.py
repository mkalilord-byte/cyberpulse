from app.campaign_evidence import assess_campaign_evidence


def sample(signals=3, evidence=4, sources=2, entities=5):
    keys = ["shared_infrastructure", "malware_recurrence", "cross_source", "temporal_cooccurrence"]
    source_names = [f"Feed {i}" for i in range(sources)]
    return {
        "signals": [{"key": key} for key in keys[:signals]],
        "evidence": [{"signal": keys[i % len(keys)], "source": source_names[i % len(source_names)]}
                    for i in range(evidence)],
        "entities": [{"kind": ["ioc", "event", "vulnerability"][i % 3],
                      "source": source_names[i % len(source_names)]} for i in range(entities)],
    }


def test_well_corroborated_requires_multiple_families_sources_and_records():
    result = assess_campaign_evidence(sample())
    assert result["level"] == "well_corroborated"
    assert result["signal_family_count"] == 3
    assert result["source_diversity"] == 2
    assert result["evidence_record_count"] == 4
    assert "not a probability" in result["interpretation"]


def test_single_source_is_not_well_corroborated():
    result = assess_campaign_evidence(sample(sources=1))
    assert result["level"] != "well_corroborated"
    assert any("source diversity" in gap.lower() for gap in result["gaps"])


def test_missing_evidence_is_insufficient():
    result = assess_campaign_evidence({"signals": [], "evidence": [], "entities": []})
    assert result["level"] == "insufficient"
    assert result["score"] == 0


def test_signal_family_counts_are_deterministic_and_scores_bounded():
    hypothesis = sample(signals=4, evidence=30, sources=10, entities=30)
    hypothesis["signals"].append({"key": "cross_source"})
    result = assess_campaign_evidence(hypothesis)
    assert result["signal_family_counts"]["cross_source"] == 2
    assert 0 <= result["score"] <= 100


def test_assessment_keeps_contextual_limitations_explicit():
    result = assess_campaign_evidence(sample())
    assert any("ATT&CK" in item for item in result["limitations"])
    assert "not a probability" in result["interpretation"]


def test_actor_context_is_grouped_without_changing_attribution_semantics():
    from app.campaign_evidence import actor_context_by_cluster

    grouped = actor_context_by_cluster([
        {"cluster_id": "cluster-1", "actor": {"id": "a1", "name": "Actor A", "reference": "https://example.test/a"},
         "status": "candidate_for_analyst_review",
         "attribution_assessment": {"score": 61, "level": "moderate_review_candidate", "assessed": True}},
        {"cluster_id": "cluster-1", "actor": {"id": "a2", "name": "Actor B"},
         "status": "context_only",
         "attribution_assessment": {"score": None, "level": "unassessed", "assessed": False}},
        {"cluster_id": "cluster-2", "actor": {"id": "a3", "name": "Actor C"},
         "status": "context_only", "attribution_assessment": {"score": None}},
        {"cluster_id": "invalid", "actor": None, "attribution_assessment": {}},
    ])
    assert len(grouped["cluster-1"]) == 2
    assert grouped["cluster-1"][0]["actor"]["name"] == "Actor A"
    assert grouped["cluster-1"][1]["status"] == "context_only"
    assert "cluster-2" in grouped
