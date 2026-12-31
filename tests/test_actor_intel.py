from types import SimpleNamespace
from app.actor_intel import _assess_actor_telemetry


def actor():
    return SimpleNamespace(stix_id="intrusion-set--actor-1", name="Example Actor")


def test_actor_assessment_uses_only_correlations_explicitly_linked_to_actor():
    event = SimpleNamespace(id=11, category="news", source_name="Feed A",
        title="Observed incident", url="https://example.test/event",
        published_at=None, collected_at=None)
    ioc = SimpleNamespace(id=22, ioc_value="bad.example", ioc_type="domain",
        source_name="Feed B", malware="Example Malware", reputation_score=80,
        confidence=85, first_seen=None, last_seen=None, reference="https://example.test/ioc")
    link = SimpleNamespace(id=1, event_id=11, ioc_id=22, confidence=90,
        correlation_type="actor_telemetry", evidence="Stored direct actor correlation",
        created_at=None)
    assessment, events, iocs, timeline = _assess_actor_telemetry(
        actor(), [link], {11: event}, {22: ioc}
    )
    assert assessment["assessed"] is True
    assert assessment["distinct_event_count"] == 1
    assert assessment["distinct_ioc_count"] == 1
    assert len(events) == 1 and len(iocs) == 1 and len(timeline) == 2
    assert "not a probability" in assessment["interpretation"]


def test_actor_without_direct_links_is_unassessed():
    assessment, events, iocs, timeline = _assess_actor_telemetry(actor(), [], {}, {})
    assert assessment["assessed"] is False
    assert assessment["score"] is None
    assert assessment["level"] == "unassessed"
    assert events == [] and iocs == [] and timeline == []
