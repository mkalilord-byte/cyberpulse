from app.evidence_gaps import assess_gap_priority


def test_vulnerability_priority_uses_available_cvss_and_epss():
    result = assess_gap_priority({
        "kind": "vulnerability",
        "details": {"cvss": 9.8, "epss": 0.8, "severity": "critical"},
    })
    assert result["score"] == 96.3
    assert result["coverage"] == 100
    assert result["band"] == "urgent_review"


def test_vulnerability_severity_fallback_is_explicitly_partial():
    result = assess_gap_priority({
        "kind": "vulnerability",
        "details": {"cvss": None, "epss": None, "severity": "high"},
    })
    assert result["score"] == 80
    assert result["coverage"] == 100
    assert result["components"] == {"severity": 80.0}


def test_ioc_priority_renormalizes_over_available_components():
    result = assess_gap_priority({
        "kind": "ioc",
        "details": {"reputation": 90, "confidence": 80, "freshness": None, "source_count": 3},
    })
    assert result["score"] == 87.1
    assert result["coverage"] == 80
    assert result["band"] == "urgent_review"


def test_missing_or_malformed_signals_are_unassessed():
    result = assess_gap_priority({
        "kind": "ioc",
        "details": {"reputation": "unknown", "confidence": None, "freshness": float("nan"), "source_count": None},
    })
    assert result["score"] is None
    assert result["band"] == "unassessed"
    assert result["coverage"] == 0


def test_values_are_bounded_and_epss_is_normalized():
    result = assess_gap_priority({
        "kind": "vulnerability",
        "details": {"cvss": 12, "epss": 1.5},
    })
    assert result["score"] == 100
    assert result["components"] == {"cvss": 100.0, "epss": 100.0}
