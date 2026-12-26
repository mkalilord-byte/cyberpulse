from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "collector"))
from early_warning_entities import assess_entity_warning, technology_mentions


def test_entity_warning_detects_known_exploited_vulnerability():
    result = assess_entity_warning({
        "event_count_24h": 4, "baseline_events_daily": 1,
        "kev_added_24h": 1, "critical_vulns_24h": 1,
        "active_sources_24h": 2,
    })
    assert result["score"] >= 50
    assert result["band"] in {"elevated", "high", "critical"}
    assert {x["key"] for x in result["signals"]} >= {"event_surge", "new_kev", "critical_vulnerability"}


def test_entity_warning_does_not_infer_risk_from_missing_data():
    result = assess_entity_warning({})
    assert result["score"] == 0
    assert result["band"] == "watch"
    assert result["signals"] == []
    assert result["alert_eligible"] is False


def test_entity_warning_includes_strategic_risk_movement():
    result = assess_entity_warning({}, strategic_score=82, strategic_delta=12)
    assert result["score"] == 20
    assert {x["key"] for x in result["signals"]} == {"strategic_risk_delta", "high_strategic_risk"}


def test_technology_matching_is_exact_and_conservative():
    assert technology_mentions("Critical issue in Microsoft Exchange Server") == ["Microsoft Exchange"]
    assert technology_mentions("The exchange rate changed") == []
    assert "Fortinet FortiOS" in technology_mentions("FortiGate appliances affected by FortiOS flaw")


def test_entity_warning_ignores_non_finite_metrics_and_strategic_scores():
    result = assess_entity_warning(
        {"kev_added_24h": float("inf"), "critical_vulns_24h": float("nan")},
        strategic_score=float("inf"),
        strategic_delta=float("inf"),
    )
    assert result["score"] == 0
    assert result["signals"] == []
