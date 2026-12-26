from app.risk_delta import compare_snapshots


def snapshot(global_score=50, orgs=None, countries=None, sectors=None):
    return {
        "generated_at": "2026-12-25T00:00:00+00:00",
        "global": {
            "score": global_score,
            "level": "moderate" if global_score is not None else "unassessed",
            "coverage": 45 if global_score is not None else 0,
            "assessment_status": "assessed" if global_score is not None else "insufficient_evidence",
            "event_count": 10,
        },
        "organizations": orgs or [],
        "countries": countries or [],
        "sectors": sectors or [],
    }


def org(slug, name, score, status="assessed", events=4):
    return {
        "slug": slug,
        "name": name,
        "score": score,
        "level": "high" if score is not None else "unassessed",
        "assessment_status": status,
        "coverage": 45 if score is not None else 0,
        "event_count": events,
        "risk_signal_events": 2 if score is not None else 0,
    }


def test_global_delta_and_ranked_entity_changes_are_calculated():
    previous = snapshot(40, orgs=[org("acme", "Acme", 30)])
    current = snapshot(55, orgs=[org("acme", "Acme", 48, events=7)])
    result = compare_snapshots(previous, current)

    assert result["global"]["score_delta"] == 15
    assert result["global"]["direction"] == "increased"
    assert result["largest_increases"][0]["identity"] == "acme"
    assert result["largest_increases"][0]["score_delta"] == 18
    assert result["largest_increases"][0]["event_count_delta"] == 3


def test_unassessed_entities_are_never_converted_to_zero():
    previous = snapshot(orgs=[org("acme", "Acme", None, "insufficient_evidence")])
    current = snapshot(orgs=[org("acme", "Acme", 35)])
    result = compare_snapshots(previous, current)

    item = result["assessment_transitions"][0]
    assert item["status"] == "newly_assessed"
    assert item["previous_score"] is None
    assert item["current_score"] == 35
    assert item["score_delta"] is None
    assert result["summary"]["unassessed_entities_are_not_scored_as_zero"] is True


def test_loss_of_assessment_is_a_transition_not_a_numeric_drop():
    previous = snapshot(orgs=[org("acme", "Acme", 72)])
    current = snapshot(orgs=[org("acme", "Acme", None, "insufficient_evidence")])
    result = compare_snapshots(previous, current)

    item = result["assessment_transitions"][0]
    assert item["status"] == "no_longer_assessed"
    assert item["score_delta"] is None
    assert result["summary"]["no_longer_assessed"] == 1


def test_new_and_missing_entities_are_reported_without_fake_score_delta():
    previous = snapshot(orgs=[org("old", "Old Corp", 60)])
    current = snapshot(orgs=[org("new", "New Corp", 80)])
    result = compare_snapshots(previous, current)

    statuses = {item["name"]: item["status"] for item in result["assessment_transitions"]}
    assert statuses == {
        "New Corp": "newly_listed",
        "Old Corp": "not_in_current_snapshot",
    }
    assert result["summary"]["entities_compared"] == 0


def test_equal_scores_are_stable_and_invalid_scores_are_not_comparable():
    previous = snapshot(50, orgs=[org("acme", "Acme", 50)])
    current = snapshot(50, orgs=[org("acme", "Acme", 50)])
    result = compare_snapshots(previous, current)

    assert result["global"]["direction"] == "stable"
    assert result["summary"]["entities_unchanged"] == 1

    invalid = snapshot(float("nan"))
    invalid_current = snapshot(60)
    assert compare_snapshots(invalid, invalid_current)["global"]["score_delta"] is None


def test_country_and_sector_entities_use_stable_keys():
    previous = snapshot(
        countries=[{"code": "IT", "name": "Italy", "score": 20, "assessment_status": "assessed"}],
        sectors=[{"name": "Technology", "score": 30, "assessment_status": "assessed"}],
    )
    current = snapshot(
        countries=[{"code": "IT", "name": "Italy", "score": 25, "assessment_status": "assessed"}],
        sectors=[{"name": "Technology", "score": 15, "assessment_status": "assessed"}],
    )
    result = compare_snapshots(previous, current)

    assert {x["entity_type"]: x["score_delta"] for x in result["largest_increases"] + result["largest_decreases"]} == {
        "country": 5,
        "sector": -15,
    }
