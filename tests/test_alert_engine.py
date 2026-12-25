from pathlib import Path
import sys
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "collector"))
from alert_rules import assess_vulnerability_alert, format_alert_message


def event(**overrides):
    values = {
        "category": "vulnerability",
        "source_name": "NVD",
        "cvss_score": None,
        "epss_score": None,
        "external_id": "CVE-2026-12345",
    }
    values.update(overrides)
    return SimpleNamespace(**values)


def test_cisa_kev_is_critical_known_exploitation_evidence():
    result = assess_vulnerability_alert(event(source_name="CISA KEV"))
    assert result["severity"] == "critical"
    assert result["category"] == "known exploited vulnerability"
    assert result["known_exploited"] is True


def test_exploit_db_reference_alert_is_high_not_known_exploited():
    result = assess_vulnerability_alert(event(source_name="Exploit-DB"))
    assert result["severity"] == "high"
    assert result["category"] == "public exploit reference"
    assert result["public_exploit_reference"] is True
    assert result["known_exploited"] is False
    assert "does not establish exploitation in the wild" in result["reasons"][0]


def test_cvss_and_epss_thresholds_generate_priority_alerts():
    cvss = assess_vulnerability_alert(event(cvss_score=9.2))
    epss = assess_vulnerability_alert(event(epss_score=0.72))
    assert cvss["severity"] == "critical"
    assert epss["severity"] == "high"


def test_below_threshold_or_non_vulnerability_does_not_alert():
    assert assess_vulnerability_alert(event(cvss_score=8.9, epss_score=0.49)) is None
    assert assess_vulnerability_alert(event(category="news", source_name="CISA KEV")) is None


def test_invalid_non_finite_scores_are_not_treated_as_alert_signals():
    assert assess_vulnerability_alert(event(cvss_score=float("nan"), epss_score=float("inf"))) is None


def test_multiple_sources_can_preserve_distinct_evidence_semantics():
    result = assess_vulnerability_alert(event(
        source_name="CISA KEV | Exploit-DB", cvss_score=9.8, epss_score=0.91
    ))
    assert result["severity"] == "critical"
    assert result["known_exploited"] is True
    assert result["public_exploit_reference"] is True
    assert len(result["reasons"]) == 4

def test_configured_cvss_threshold_controls_the_alert_trigger():
    item = event(cvss_score=9.2)
    assert assess_vulnerability_alert(item, min_cvss=9.5) is None
    result = assess_vulnerability_alert(item, min_cvss=9.0)
    assert result["severity"] == "critical"


def test_alert_message_uses_real_line_breaks_and_deduplicates_source_links():
    message = format_alert_message("high", "Example CVE", "Trigger: EPSS threshold", [
        {"label": "NVD", "url": "https://nvd.nist.gov/vuln/detail/CVE-2026-12345"},
        {"label": "Duplicate NVD", "url": "https://nvd.nist.gov/vuln/detail/CVE-2026-12345"},
    ])
    assert message.splitlines()[0] == "CyberPulse | HIGH"
    assert "Example CVE" in message.splitlines()[1]
    assert message.count("https://nvd.nist.gov/vuln/detail/CVE-2026-12345") == 1
