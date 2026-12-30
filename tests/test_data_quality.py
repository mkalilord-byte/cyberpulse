from app.data_quality import assess_data_quality


def test_data_quality_excludes_unavailable_dimensions_and_intentionally_skipped_sources():
    result = assess_data_quality(
        {
            "events_published_at_coverage": 100,
            "vulnerabilities_cvss_coverage": None,
            "vulnerabilities_epss_coverage": None,
            "iocs_scoring_coverage": 100,
            "iocs_freshness_coverage": 100,
        },
        [
            {"name": "ThreatFox", "status": "success"},
            {"name": "TAXII 2.1", "status": "skipped"},
            {"name": "URLhaus", "status": "awaiting_first_run"},
        ],
    )

    assert result["score"] == 100.0
    assert result["band"] == "excellent"
    assert result["dimensions"]["source_availability"] == 100.0
    assert "vulnerability_cvss_coverage" not in result["dimensions"]


def test_data_quality_flags_failed_and_stale_sources():
    result = assess_data_quality(
        {
            "events_published_at_coverage": 80,
            "vulnerabilities_cvss_coverage": 100,
            "vulnerabilities_epss_coverage": 100,
            "iocs_scoring_coverage": 100,
            "iocs_freshness_coverage": 100,
        },
        [
            {"name": "ThreatFox", "status": "success"},
            {"name": "URLhaus", "status": "failed"},
            {"name": "Feed A", "status": "stale"},
        ],
    )

    assert result["score"] < 100
    assert result["band"] in {"good", "fair", "degraded"}
    assert result["dimensions"]["source_availability"] == round(100 / 3, 1)
    assert any(item.get("source") == "URLhaus" for item in result["findings"])
    assert any(item.get("source") == "Feed A" for item in result["findings"])


def test_data_quality_returns_unassessed_when_no_dimensions_are_available():
    result = assess_data_quality(
        {
            "events_published_at_coverage": None,
            "vulnerabilities_cvss_coverage": None,
            "vulnerabilities_epss_coverage": None,
            "iocs_scoring_coverage": None,
            "iocs_freshness_coverage": None,
        },
        [{"name": "TAXII 2.1", "status": "skipped"}],
    )

    assert result["score"] is None
    assert result["band"] == "unassessed"
    assert result["dimensions"] == {}


def test_data_quality_score_is_provisional_when_measurement_coverage_is_low():
    result = assess_data_quality(
        {
            "events_published_at_coverage": 100,
            "vulnerabilities_cvss_coverage": None,
            "vulnerabilities_epss_coverage": None,
            "iocs_scoring_coverage": None,
            "iocs_freshness_coverage": None,
        },
        [{"name": "ThreatFox", "status": "awaiting_first_run"}],
    )

    assert result["score"] == 100.0
    assert result["coverage_percent"] == 15.0
    assert result["assessed_dimensions"] == 1
    assert result["band"] == "provisional"
    assert "vulnerability_cvss_coverage" in result["unassessed_dimensions"]
