from types import SimpleNamespace

from app.strategic_risk import _risk_for_events


def make_event(**overrides):
    values = {
        "id": 1,
        "category": "news",
        "title": "A general security article",
        "summary": "",
        "source_name": "Security feed",
        "cvss_score": None,
        "epss_score": None,
        "cvss_severity": None,
        "severity": None,
    }
    values.update(overrides)
    return SimpleNamespace(**values)


def test_text_mention_without_risk_signal_is_unassessed():
    result = _risk_for_events([make_event()], require_signal=True)

    assert result["score"] is None
    assert result["level"] == "unassessed"
    assert result["assessment_status"] == "insufficient_evidence"
    assert result["coverage"] == 0


def test_empty_event_set_is_unassessed():
    result = _risk_for_events([], require_signal=True)

    assert result["score"] is None
    assert result["risk_signal_events"] == 0


def test_critical_event_is_a_measurable_signal():
    result = _risk_for_events(
        [make_event(cvss_severity="critical")],
        require_signal=True,
    )

    assert result["score"] == 100.0
    assert result["level"] == "critical"
    assert result["risk_signal_events"] == 1
    assert result["components"]["critical_exposure"] == 100.0


def test_vulnerability_component_uses_available_cvss_epss_and_kev():
    event = make_event(
        category="vulnerability",
        cvss_score=9.0,
        epss_score=0.9,
        source_name="CISA KEV",
    )
    result = _risk_for_events([event], require_signal=True)

    assert result["score"] == 91.7
    assert result["components"]["vulnerability"] == 91.7
    assert result["coverage"] == 45


def test_ioc_reputation_is_counted_as_risk_evidence():
    event = make_event()
    ioc = SimpleNamespace(id=22, reputation_score=95.0)

    result = _risk_for_events(
        [event],
        iocs_by_event={event.id: {ioc.id: ioc}},
        require_signal=True,
    )

    assert result["score"] == 95.0
    assert result["components"]["ioc_exposure"] == 95.0
    assert result["coverage"] == 25



def test_public_exploit_reference_contributes_to_vulnerability_signal():
    event = make_event(category="vulnerability", source_name="Exploit-DB")
    result = _risk_for_events([event], require_signal=True)

    assert result["score"] == 75.0
    assert result["components"]["vulnerability"] == 75.0
    assert result["risk_signal_events"] == 1



def test_cve_regex_matches_standard_identifiers():
    from app.strategic_risk import CVE_RE

    assert CVE_RE.findall("CVE-2026-1234 and cve-2025-98765") == ["CVE-2026-1234", "cve-2025-98765"]
