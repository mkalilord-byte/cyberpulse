from types import SimpleNamespace
from app.integrations import event_to_cef, event_to_leef, event_to_json


def sample():
    return SimpleNamespace(
        id=42, source_name="CISA | NVD", category="vulnerability",
        title="Example | CVE-2026-1234", summary="A=b\\nsecond line",
        url="https://example.test/a?x=1", severity="critical", confidence="high",
        published_at=None, collected_at=None, external_id="CVE-2026-1234",
        cvss_score=9.8, epss_score=0.91,
    )


def test_cef_serialization_escapes_header_and_extension():
    result = event_to_cef(sample())
    assert result.startswith("CEF:0|CyberPulse|CTI|1.0|42|Example \\| CVE-2026-1234|10|")
    assert "cs2=9.8" in result
    assert "msg=A\\=b" in result


def test_leef_serialization_is_tab_delimited_and_sanitized():
    result = event_to_leef(sample())
    assert result.startswith("LEEF:2.0\\tCyberPulse\\tCTI")
    assert "eventId=42" in result
    assert "\\n" not in result


def test_json_serialization_preserves_normalized_fields():
    result = event_to_json(sample())
    assert result["id"] == 42
    assert result["severity"] == "critical"
    assert result["cvss_score"] == 9.8
