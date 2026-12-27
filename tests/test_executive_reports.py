import csv
import io
import json

import pytest

from app.executive_reports import serialize_report


@pytest.fixture
def report():
    return {
        "generated_at": "2026-12-27T12:00:00+00:00",
        "executive_summary": "Global score 61; coverage 72%.",
        "global": {"score": 61, "level": "high", "coverage": 72},
        "coverage": {"events_analyzed": 120},
        "priority_findings": [
            {"type": "organization", "name": "Example Corp", "score": 80,
             "level": "high", "events": 9, "risk_signal_events": 3},
            {"type": "country_text_mention", "name": "Italy", "score": 42,
             "level": "moderate", "mentions": 12, "risk_signal_events": 1},
        ],
        "limitations": ["Public-source intelligence only."],
    }


def test_json_export_is_complete_and_machine_readable(report):
    body, media_type, extension = serialize_report(report, "json")
    assert json.loads(body) == report
    assert media_type.startswith("application/json")
    assert extension == "json"


def test_csv_export_contains_global_and_priority_rows(report):
    body, media_type, extension = serialize_report(report, "csv")
    rows = list(csv.reader(io.StringIO(body)))
    assert rows[1][0:4] == ["global", "Global cyber risk index", "61", "high"]
    assert rows[2][1] == "Example Corp"
    assert rows[3][4] == "12"
    assert media_type.startswith("text/csv")
    assert extension == "csv"


def test_html_export_escapes_untrusted_report_content(report):
    report["executive_summary"] = "<script>alert(1)</script>"
    body, media_type, extension = serialize_report(report, "html")
    assert "<script>" not in body
    assert "&lt;script&gt;" in body
    assert "Example Corp" in body
    assert media_type.startswith("text/html")
    assert extension == "html"


def test_unknown_export_format_is_rejected(report):
    with pytest.raises(ValueError):
        serialize_report(report, "pdf")
