from campaign_intelligence import actor_context_note, index_actor_context


def test_actor_context_is_indexed_by_campaign_cluster_and_ranked():
    indexed = index_actor_context([
        {"cluster_id": "cluster-a", "actor": {"id": "g1", "name": "Group One"},
         "status": "candidate_for_analyst_review",
         "attribution_assessment": {"score": 72, "level": "strong_review_candidate"}},
        {"cluster_id": "cluster-a", "actor": {"id": "g2", "name": "Group Two"},
         "status": "context_only",
         "attribution_assessment": {"score": None, "level": "unassessed"}},
        {"cluster_id": "cluster-b", "actor": {"id": "g3", "name": "Group Three"},
         "status": "context_only", "attribution_assessment": {"score": 10}},
        {"cluster_id": "bad", "actor": None, "attribution_assessment": {}},
    ])
    assert len(indexed["cluster-a"]) == 2
    assert indexed["cluster-a"][0]["actor_name"] == "Group One"
    assert indexed["cluster-a"][1]["score"] is None
    assert "cluster-b" in indexed


def test_actor_context_note_never_claims_attribution():
    indexed = index_actor_context([
        {"cluster_id": "cluster-a", "actor": {"name": "Group One"},
         "status": "candidate_for_analyst_review",
         "attribution_assessment": {"score": 72, "level": "strong_review_candidate"}}
    ])
    note = actor_context_note(indexed["cluster-a"])
    assert "analyst review" in note
    assert "not a finding" in note
    assert "Group One" in note


def test_empty_actor_context_produces_no_note():
    assert actor_context_note([]) == ""
