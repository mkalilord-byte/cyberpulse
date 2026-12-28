from types import SimpleNamespace
from app.integrations import event_to_cef, event_to_leef, event_to_json, _json_list


def sample():
    return SimpleNamespace(
        id=42, source_name="CISA | NVD", category="vulnerability",
        title="Example | CVE-2026-1234", summary="A=b\nsecond line",
        url="https://example.test/a?x=1", severity="critical", confidence="high",
        published_at=None, collected_at=None, external_id="CVE-2026-1234",
        cvss_score=9.8, cvss_severity="critical", epss_score=0.91,
    )


def test_cef_serialization_escapes_header_and_extension():
    result = event_to_cef(sample())
    assert result.startswith("CEF:0|CyberPulse|CTI|1.0|vulnerability.critical|Example \\| CVE-2026-1234|10|")
    assert "cn1=9.8" in result
    assert "cn2=0.91" in result
    assert "cs5=42" in result
    assert "msg=A\\=b" in result


def test_leef_serialization_is_tab_delimited_and_sanitized():
    result = event_to_leef(sample())
    assert result.startswith("LEEF:2.0|CyberPulse|CTI|1.0|vulnerability|x09|")
    assert "eventId=42" in result
    assert "\n" not in result


def test_json_serialization_preserves_normalized_fields():
    result = event_to_json(sample())
    assert result["id"] == 42
    assert result["severity"] == "critical"
    assert result["cvss_score"] == 9.8


def test_enriched_cvss_severity_is_used_for_siem_severity():
    event = sample()
    event.severity = "unknown"
    result = event_to_json(event)
    assert result["severity"] == "critical"
    assert result["source_severity"] == "unknown"
    assert event_to_cef(event).startswith("CEF:0|CyberPulse|CTI|1.0|vulnerability.critical|Example \\| CVE-2026-1234|10|")
    assert "severity=critical" in event_to_leef(event)
    assert "sev=10" in event_to_leef(event)
    assert "devTimeFormat=yyyy-MM-dd'T'HH:mm:ss.SSSZ" in event_to_leef(event)


def test_malformed_ioc_tags_are_safe_for_siem_export():
    assert _json_list("[broken-json") == []
    assert _json_list('{"not":"a list"}') == []


def test_cef_receipt_time_is_epoch_milliseconds():
    from datetime import datetime, timezone

    event = sample()
    event.collected_at = datetime(2026, 1, 1, tzinfo=timezone.utc)
    assert "rt=1767225600000" in event_to_cef(event)
