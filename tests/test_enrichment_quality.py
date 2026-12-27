from datetime import datetime, timedelta, timezone

from app.enrichment_quality import assess_enrichment_quality

NOW = datetime(2026, 12, 27, 12, 0, tzinfo=timezone.utc)


def test_complete_enrichment_requires_nvd_and_epss():
    result = assess_enrichment_quality({
        "cvss_vector": "CVSS:3.1/AV:N", "cwe_ids": ["CWE-79"],
        "epss_score": 0.8, "checked_at": NOW,
    }, now=NOW)
    assert result["status"] == "complete"
    assert result["coverage_percent"] == 100
    assert result["missing_sources"] == []


def test_partial_enrichment_reports_missing_provider():
    result = assess_enrichment_quality({
        "nvd_description": "Description", "epss_score": None, "checked_at": NOW,
    }, now=NOW)
    assert result["status"] == "partial"
    assert result["coverage_percent"] == 50
    assert result["missing_sources"] == ["FIRST EPSS"]


def test_pending_enrichment_does_not_claim_negative_findings():
    result = assess_enrichment_quality({}, now=NOW)
    assert result["status"] == "pending"
    assert result["coverage_percent"] == 0
    assert result["missing_sources"] == ["NVD metadata", "FIRST EPSS"]


def test_old_successful_enrichment_is_stale():
    result = assess_enrichment_quality({
        "cvss_vector": "CVSS:3.1/AV:N", "epss_score": 0.2,
        "checked_at": NOW - timedelta(days=3),
    }, now=NOW)
    assert result["status"] == "stale"
    assert result["coverage_percent"] == 100


def test_missing_kev_membership_is_not_part_of_enrichment_completeness():
    result = assess_enrichment_quality({
        "cvss_vector": "CVSS:3.1/AV:N", "epss_score": 0.2,
        "checked_at": NOW, "kev": False,
    }, now=NOW)
    assert result["status"] == "complete"
