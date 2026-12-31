from app.response_cases import build_action_plan, CASE_TRANSITIONS


def test_cve_evidence_generates_validation_and_approval_gated_remediation():
    report = {
        "links": [{"match_type": "exact_cve", "entity_id": "CVE-2026-12345"}],
        "signals": {"kev_match": True},
    }
    actions = build_action_plan(report)
    by_key = {item["action_key"]: item for item in actions}
    assert "validate-cve-applicability" in by_key
    remediation = by_key["prepare-remediation-change"]
    assert remediation["requires_approval"] is True
    assert remediation["approval_status"] == "pending"
    assert remediation["status"] == "planned"


def test_ioc_evidence_generates_human_containment_review_not_automatic_block():
    actions = build_action_plan({
        "links": [{"match_type": "exact_ioc", "entity_id": "bad.example"}],
        "signals": {},
    })
    containment = next(item for item in actions if item["action_key"] == "prepare-containment-review")
    assert containment["requires_approval"] is True
    assert "does not execute" in containment["description"]


def test_contextual_links_are_reviewed_without_claiming_attribution():
    actions = build_action_plan({
        "links": [{"match_type": "actor_campaign", "entity_id": "intrusion-set--example"}],
        "signals": {},
    })
    context = next(item for item in actions if item["action_key"] == "review-threat-context")
    assert "not attribution" in context["description"]


def test_no_correlations_produce_coverage_review_not_a_low_risk_claim():
    actions = build_action_plan({"links": [], "signals": {}})
    assert len(actions) == 2
    assert actions[0]["action_key"] == "review-coverage-gaps"
    assert "not evidence that the asset is safe" in actions[0]["description"]


def test_case_state_machine_allows_reopen_but_prevents_direct_approval_skip():
    assert "triaged" in CASE_TRANSITIONS["open"]
    assert "in_progress" in CASE_TRANSITIONS["closed"]
    assert "closed" not in CASE_TRANSITIONS["closed"]
