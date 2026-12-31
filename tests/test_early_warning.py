from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "collector"))
from early_warning import assess_early_warning


def test_empty_metrics_are_watch_and_never_alert():
    result = assess_early_warning({})
    assert result["score"] == 0
    assert result["band"] == "watch"
    assert result["signals"] == []
    assert result["alert_eligible"] is False
    assert result["coverage"] == 0


def test_volume_surge_requires_a_minimum_historical_baseline():
    no_baseline = assess_early_warning({"event_count_24h": 100, "baseline_events_daily": 0})
    mature = assess_early_warning({"event_count_24h": 30, "baseline_events_daily": 10})
    assert not any(x["key"] == "event_volume_surge" for x in no_baseline["signals"])
    assert any(x["key"] == "event_volume_surge" for x in mature["signals"])
    assert mature["baseline_mature"] is True


def test_multiple_independent_signal_families_can_raise_an_early_warning():
    metrics = {
        "event_count_24h": 60, "baseline_events_daily": 10,
        "kev_added_24h": 2, "critical_vulns_24h": 4,
        "high_confidence_iocs_24h": 5, "active_campaigns_24h": 3,
        "active_sources_24h": 5, "signal_families_24h": 5,
    }
    result = assess_early_warning(metrics, alert_threshold=65)
    assert result["score"] == 100
    assert result["band"] == "critical"
    assert result["alert_eligible"] is True
    assert result["confidence"] >= 50
    assert len(result["signals"]) >= 4


def test_one_signal_alone_does_not_trigger_early_warning():
    result = assess_early_warning({"kev_added_24h": 1, "active_sources_24h": 1})
    assert result["score"] == 18
    assert result["alert_eligible"] is False


def test_invalid_negative_and_non_finite_metrics_are_ignored():
    result = assess_early_warning({
        "kev_added_24h": -5, "critical_vulns_24h": float("nan"),
        "active_campaigns_24h": "not-a-number", "event_count_24h": 500,
        "baseline_events_daily": 0,
    })
    assert result["score"] == 0
    assert result["signals"] == []


def test_more_independent_sources_improve_coverage_and_confidence():
    low = assess_early_warning({"kev_added_24h": 1, "active_sources_24h": 1})
    high = assess_early_warning({"kev_added_24h": 1, "active_sources_24h": 4,
                                 "signal_families_24h": 3})
    assert high["coverage"] > low["coverage"]
    assert high["confidence"] > low["confidence"]


def test_multiple_rising_strategic_risk_entities_add_an_independent_signal():
    baseline = assess_early_warning({"kev_added_24h": 1})
    rising = assess_early_warning({"kev_added_24h": 1, "rising_risk_entities_24h": 3})
    assert rising["score"] > baseline["score"]
    assert any(x["key"] == "strategic_risk_acceleration" for x in rising["signals"])


def test_epss_and_public_exploit_references_are_separate_signals():
    result = assess_early_warning({
        "high_epss_vulns_24h": 3,
        "public_exploit_refs_24h": 2,
    })
    signals = {item["key"]: item for item in result["signals"]}
    assert "high_epss_vulnerabilities" in signals
    assert "public_exploit_references" in signals
    assert "not confirmation" in signals["public_exploit_references"]["detail"].lower()
    assert result["score"] > 0
    assert result["alert_eligible"] is False


def test_new_vulnerability_signals_ignore_invalid_metrics():
    result = assess_early_warning({
        "high_epss_vulns_24h": float("nan"),
        "public_exploit_refs_24h": -3,
    })
    assert result["score"] == 0
    assert result["signals"] == []
