from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "collector"))
from alert_intelligence import assess_alert_priority, alert_correlation_key


def test_priority_combines_severity_and_explicit_exploitation_evidence():
    basic = assess_alert_priority("priority vulnerability", "high", "CVE-2026-12345", "CVSS 9.2")
    kev = assess_alert_priority("known exploited vulnerability", "critical", "CVE-2026-12345",
                                "CISA KEV", [{"cvss_score": 9.2, "epss_score": 0.8}])
    assert kev["priority_score"] > basic["priority_score"]
    assert kev["priority_band"] == "critical"
    assert any("known-exploitation" in x for x in kev["priority_reasons"])


def test_missing_or_invalid_metrics_do_not_reduce_priority():
    result = assess_alert_priority("high-confidence IOC", "high", "example.test", "reputation unavailable",
                                   [{"reputation_score": float("nan")}])
    assert result["priority_score"] == 63.0
    assert result["priority_band"] == "medium"


def test_priority_is_bounded_and_adds_corroboration():
    result = assess_alert_priority("known exploited vulnerability", "critical", "CVE-2026-12345",
                                   "CISA KEV", [{"cvss_score": 10, "epss_score": 1,
                                                "source_count": 8, "confidence_score": 100}])
    assert result["priority_score"] == 100
    assert result["priority_band"] == "critical"


def test_cve_observations_share_a_correlation_key_across_categories():
    first = alert_correlation_key("priority vulnerability", "CVE-2026-12345", "CVSS 9.2",
                                  identity="event:1")
    second = alert_correlation_key("known exploited vulnerability", "CVE-2026-12345", "CISA KEV",
                                   identity="event:2")
    assert first == second == "cve:cve-2026-12345"


def test_campaign_and_risk_entities_have_stable_separate_keys():
    campaign = alert_correlation_key("campaign intelligence", "Operation X", "context",
                                     hypothesis_id="hyp-123")
    risk = alert_correlation_key("strategic_risk_delta", "Risk increased", "movement",
                                 evidence=[{"identity": "organization:acme"}])
    assert campaign == "campaign:hyp-123"
    assert risk == "risk:organization:acme"


def test_ioc_key_uses_normalized_indicator_not_database_row_id():
    first = alert_correlation_key("high-confidence IOC", "EXAMPLE.COM", "confidence 90", identity="ioc:1")
    second = alert_correlation_key("high-confidence IOC", "example.com", "confidence 95", identity="ioc:2")
    assert first == second == "ioc:example.com"


def test_ioc_text_metrics_and_source_diversity_contribute_when_structured_fields_are_absent():
    single = assess_alert_priority("high-confidence IOC", "high", "example.test",
                                   "reputation: 95; confidence: 80; sources: ThreatFox")
    corroborated = assess_alert_priority("high-confidence IOC", "high", "example.test",
                                         "reputation: 95; confidence: 80; sources: ThreatFox | URLhaus")
    assert corroborated["priority_score"] > single["priority_score"]
    assert any("IOC reputation" in x for x in corroborated["priority_reasons"])
    assert any("source corroboration" in x for x in corroborated["priority_reasons"])


def test_early_warning_score_contributes_to_alert_priority():
    result = assess_alert_priority("early_warning_global", "high",
        "Early warning: multi-signal threat activity increasing",
        "Converging public-source threat signals",
        [{"early_warning_score": 80, "confidence_score": 85, "source_count": 4}])
    assert result["priority_score"] > 63
    assert any("Early-warning convergence" in x for x in result["priority_reasons"])


def test_early_warning_observations_share_one_global_alert_thread():
    first = alert_correlation_key("early_warning_global", "Early warning: activity increasing",
                                  "score 65", identity="early-warning:cycle-1")
    second = alert_correlation_key("early_warning_global", "Early warning: activity increasing",
                                   "score 82", identity="early-warning:cycle-2")
    assert first == second == "early-warning:global"
