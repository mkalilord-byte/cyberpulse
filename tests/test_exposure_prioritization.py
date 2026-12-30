import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "collector"))

from exposure_prioritization import _score


def test_kev_and_high_cvss_produce_critical_threat_informed_score():
    asset = {"id": 1, "asset_type": "ip", "asset_value": "8.8.8.8",
        "source_name": "Shodan passive host dataset", "last_seen": "2026-12-30",
        "confidence": 90, "metadata_json": '{"ports":[443],"vulnerabilities":["CVE-2026-12345"]}'}
    vulnerabilities = {"CVE-2026-12345": {"external_id": "CVE-2026-12345",
        "source_name": "CISA KEV", "cvss_score": 10.0, "epss_score": 0.99,
        "kev_date_added": "2026-12-01"}}
    score, band, confidence, coverage, factors, evidence = _score(asset, vulnerabilities, [], 0)
    assert score == 88.8
    assert band == "provisional"
    assert confidence == 76
    assert coverage == 50.0
    assert factors["cisa_kev"] == 25.0
    assert evidence["matched_cves"][0]["cve"] == "CVE-2026-12345"


def test_no_threat_or_exposure_evidence_is_not_mislabeled_low_risk():
    asset = {"id": 2, "asset_type": "certificate", "asset_value": "crtsh:123",
        "source_name": "crt.sh", "last_seen": "2026-12-30",
        "confidence": 90, "metadata_json": "{}"}
    score, band, confidence, coverage, factors, evidence = _score(asset, {}, [], 0)
    assert score == 0.0
    assert band == "insufficient_evidence"
    assert coverage == 0.0
    assert confidence == 36


def test_ioc_and_campaign_context_contribute_to_priority():
    asset = {"id": 3, "asset_type": "service", "asset_value": "8.8.8.8:443",
        "source_name": "Shodan passive host dataset", "last_seen": "2026-12-30",
        "confidence": 80, "metadata_json": '{"ports":[443]}'}
    iocs = [{"ioc_value": "8.8.8.8", "ioc_type": "ip",
        "reputation_score": 90, "source_name": "ThreatFox"}]
    score, band, confidence, coverage, factors, evidence = _score(asset, {}, iocs, 2)
    assert factors["passive_service_exposure"] == 10.0
    assert factors["ioc_reputation"] == 9.0
    assert factors["campaign_context"] == 5.0
    assert score == 24.0
    assert coverage == 75.0
    assert band == "provisional"
