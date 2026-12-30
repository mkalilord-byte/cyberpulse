import os

os.environ.setdefault("DATABASE_URL", "sqlite://")

from datetime import datetime, timezone, timedelta

from app.investigations import _entity_payload, _event_payload, _ioc_payload, _json_list, _timeline_sort_key


class IOCStub:
    id = 7
    ioc_value = "203.0.113.10"
    ioc_type = "ip"
    source_name = "ThreatFox"
    threat_type = "botnet_cc"
    malware = "ExampleFamily"
    confidence = 85
    reputation_score = 91.0
    confidence_score = 85.0
    freshness_score = 90.0
    source_count = 2
    first_seen = None
    last_seen = None
    reference = "https://example.test/ioc"
    tags = '["botnet","c2"]'
    scoring_evidence = '{"source_count":2}'


class EventStub:
    id = 9
    title = "Example vulnerability"
    summary = "Evidence summary"
    source_name = "Public CTI"
    category = "vulnerability"
    url = "https://example.test/event"
    published_at = None
    collected_at = None
    external_id = "CVE-2026-12345"
    cvss_severity = "high"
    severity = "unknown"
    cvss_score = 8.1
    epss_score = 0.4


class EntityStub:
    stix_id = "intrusion-set--example"
    external_id = "G0001"
    object_type = "intrusion-set"
    name = "Example actor"
    description = "Published framework description"
    aliases = '["Alias A","Alias B"]'
    url = "https://attack.mitre.org/groups/G0001/"
    modified_at = None
    source_version = "enterprise-attack"


def test_json_list_handles_valid_invalid_and_non_list_values():
    assert _json_list('["a","b"]') == ["a", "b"]
    assert _json_list('{"not":"a list"}') == []
    assert _json_list("not-json") == []
    assert _json_list(None) == []


def test_ioc_payload_preserves_source_and_scoring_provenance():
    result = _ioc_payload(IOCStub())
    assert result["value"] == "203.0.113.10"
    assert result["source"] == "ThreatFox"
    assert result["tags"] == ["botnet", "c2"]
    assert result["reputation_score"] == 91.0
    assert result["scoring_evidence"] == '{"source_count":2}'


def test_event_payload_keeps_original_source_and_reference():
    result = _event_payload(EventStub())
    assert result["id"] == 9
    assert result["source"] == "Public CTI"
    assert result["url"] == "https://example.test/event"
    assert result["external_id"] == "CVE-2026-12345"
    assert result["cvss"] == 8.1


def test_entity_payload_marks_framework_object_without_attribution_claim():
    result = _entity_payload(EntityStub())
    assert result["stix_id"] == "intrusion-set--example"
    assert result["type"] == "intrusion-set"
    assert result["aliases"] == ["Alias A", "Alias B"]
    assert result["source_version"] == "enterprise-attack"



def test_timeline_sort_key_handles_naive_aware_and_missing_timestamps():
    aware = datetime(2026, 12, 30, 10, 0, tzinfo=timezone.utc)
    naive = datetime(2026, 12, 30, 11, 0)
    earlier = datetime(2026, 12, 30, 9, 0, tzinfo=timezone(timedelta(hours=1)))
    assert _timeline_sort_key({"timestamp": naive}) == aware.timestamp() + 3600
    assert _timeline_sort_key({"timestamp": aware}) > _timeline_sort_key({"timestamp": earlier})
    assert _timeline_sort_key({"timestamp": None}) == float("-inf")
