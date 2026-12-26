from datetime import datetime, timezone, timedelta

from app.correlation_quality import assess_correlation_quality, deduplicate_correlation_edges


def test_contextual_evidence_remains_unscored():
    result = assess_correlation_quality({
        "family": "published_attack_knowledge",
        "confidence": None,
        "evidence": "ATT&CK relationship",
    })
    assert result["assessed"] is False
    assert result["score"] is None
    assert result["band"] == "context_only"


def test_stored_correlation_quality_is_explainable_and_bounded():
    now = datetime(2026, 12, 26, tzinfo=timezone.utc)
    result = assess_correlation_quality({
        "family": "stored_correlation",
        "confidence": 90,
        "evidence": "A sufficiently detailed explanation of the recorded relationship and its source context.",
        "provenance": "intelligence_correlations record #12",
        "recorded_at": now.isoformat(),
    }, now=now)
    assert 0 <= result["score"] <= 100
    assert result["band"] == "strong_review_candidate"
    assert result["components"]["recorded_confidence"] == 90
    assert len(result["reasons"]) >= 2


def test_missing_evidence_and_old_timestamp_reduce_review_quality():
    now = datetime(2026, 12, 26, tzinfo=timezone.utc)
    result = assess_correlation_quality({
        "family": "stored_correlation",
        "confidence": 20,
        "evidence": "",
        "provenance": "",
        "recorded_at": (now - timedelta(days=180)).isoformat(),
    }, now=now)
    assert result["score"] < 55
    assert result["band"] == "weak_review_candidate"


def test_deduplication_preserves_observation_count_and_best_recorded_confidence():
    edges = [
        {"id": "a", "source": "ioc:1", "target": "event:2", "family": "stored_correlation",
         "type": "mentions", "confidence": 55, "recorded_at": "2026-12-20T00:00:00+00:00"},
        {"id": "b", "source": "event:2", "target": "ioc:1", "family": "stored_correlation",
         "type": "mentions", "confidence": 80, "recorded_at": "2026-12-25T00:00:00+00:00"},
    ]
    result = deduplicate_correlation_edges(edges)
    assert len(result) == 1
    assert result[0]["observation_count"] == 2
    assert result[0]["confidence"] == 80
    assert set(result[0]["observation_ids"]) == {"a", "b"}
