from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "collector"))
from risk_delta import assess_risk_delta, compare_risk_snapshots, risk_entities


def snapshot(global_score=50, global_coverage=80, organizations=None, countries=None, sectors=None):
    return {
        "global": {"score": global_score, "coverage": global_coverage, "level": "medium"},
        "organizations": organizations or [],
        "countries": countries or [],
        "sectors": sectors or [],
    }


def test_first_snapshot_only_establishes_baseline():
    changes = compare_risk_snapshots(None, snapshot())
    assert len(changes) == 1
    assert changes[0]["direction"] == "baseline"
    assert changes[0]["alert"] is False


def test_material_increase_and_decrease_are_detected():
    before = snapshot(40)
    after = snapshot(51)
    increase = compare_risk_snapshots(before, after, threshold=8)[0]
    decrease = compare_risk_snapshots(after, before, threshold=8, alert_decreases=True)[0]
    assert increase["delta"] == 11
    assert increase["direction"] == "increased"
    assert increase["alert"] is True
    assert decrease["direction"] == "decreased"
    assert decrease["alert"] is True


def test_small_changes_and_low_coverage_do_not_alert():
    before = snapshot(40, 80)
    small = compare_risk_snapshots(before, snapshot(45, 80), threshold=8)[0]
    low_coverage = compare_risk_snapshots(before, snapshot(60, 10), threshold=8)[0]
    assert small["alert"] is False
    assert low_coverage["alert"] is False
    assert low_coverage["coverage_eligible"] is False


def test_unassessed_entities_are_not_converted_to_zero():
    before = snapshot(40, organizations=[
        {"slug": "acme", "name": "Acme", "score": 70, "coverage": 60}
    ])
    after = snapshot(42, organizations=[
        {"slug": "acme", "name": "Acme", "score": None, "coverage": 0}
    ])
    changes = compare_risk_snapshots(before, after, threshold=1)
    assert [x["entity_key"] for x in changes] == ["global"]
    assert risk_entities(after).get("organization:acme") is None


def test_entity_identity_is_stable_and_sector_country_are_included():
    data = snapshot(
        organizations=[{"slug": "acme-corp", "name": "Acme Corp", "score": 55, "coverage": 50}],
        countries=[{"code": "IT", "name": "Italy", "score": 45, "coverage": 40}],
        sectors=[{"name": "Technology", "score": 60, "coverage": 70}],
    )
    keys = set(risk_entities(data))
    assert {"global", "organization:acme-corp", "country:it", "sector:technology"} <= keys


def test_new_entities_are_baselines_not_risk_increases():
    before = snapshot()
    after = snapshot(42, organizations=[
        {"slug": "newco", "name": "NewCo", "score": 95, "coverage": 80}
    ])
    changes = compare_risk_snapshots(before, after, threshold=1)
    org = next(x for x in changes if x["entity_type"] == "organization")
    assert org["direction"] == "baseline"
    assert org["alert"] is False


def test_invalid_scores_are_ignored():
    assert risk_entities(snapshot(global_score=float("nan"))) == {}
    assert risk_entities(snapshot(global_score=101)) == {}


def test_subthreshold_changes_accumulate_from_last_alert_baseline():
    first = assess_risk_delta(50, 54, 50, threshold=8)
    second = assess_risk_delta(54, 59, 50, threshold=8)
    assert first["alert"] is False
    assert second["delta"] == 5
    assert second["alert_delta"] == 9
    assert second["alert"] is True


def test_cumulative_decrease_alert_is_opt_in():
    disabled = assess_risk_delta(60, 49, 60, threshold=8)
    enabled = assess_risk_delta(60, 49, 60, threshold=8, alert_decreases=True)
    assert disabled["alert"] is False
    assert enabled["alert"] is True
