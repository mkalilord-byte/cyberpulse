from datetime import datetime, timezone, timedelta
import math

from app.correlation_quality import assess_correlation_quality, deduplicate_correlation_edges, summarize_campaign_evidence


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


def test_malformed_and_non_finite_confidence_use_neutral_component():
    for value in ("not-a-number", float("nan"), float("inf"), float("-inf"), object()):
        result = assess_correlation_quality({
            "family": "stored_correlation",
            "confidence": value,
            "evidence": "Detailed evidence text with sufficient context for analyst review.",
            "provenance": "record #1",
        })
        assert result["components"]["recorded_confidence"] == 50.0
        assert math.isfinite(result["score"])
        assert 0 <= result["score"] <= 100


def test_confidence_is_clamped_to_documented_range():
    low = assess_correlation_quality({"family": "stored_correlation", "confidence": -500})
    high = assess_correlation_quality({"family": "stored_correlation", "confidence": 500})
    assert low["components"]["recorded_confidence"] == 0.0
    assert high["components"]["recorded_confidence"] == 100.0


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


def test_deduplication_ignores_invalid_confidence_values():
    edges = [
        {"id": "a", "source": "ioc:1", "target": "event:2", "family": "stored_correlation",
         "type": "mentions", "confidence": 80},
        {"id": "b", "source": "event:2", "target": "ioc:1", "family": "stored_correlation",
         "type": "mentions", "confidence": float("nan")},
    ]
    result = deduplicate_correlation_edges(edges)
    assert len(result) == 1
    assert result[0]["confidence"] == 80
    assert result[0]["observation_count"] == 2


def test_campaign_evidence_summary_deduplicates_and_classifies_review_quality():
    edges = [
        {"id": "a", "source": "ioc:1", "target": "event:2", "family": "stored_correlation",
         "type": "mentions", "confidence": 90,
         "evidence": "Detailed evidence explains the exact relationship and the source record for analyst verification.",
         "provenance": "correlation record #1", "recorded_at": "2026-12-25T00:00:00+00:00"},
        {"id": "b", "source": "event:2", "target": "ioc:1", "family": "stored_correlation",
         "type": "mentions", "confidence": 85,
         "evidence": "Another observation of the same relationship with a traceable source record and context.",
         "provenance": "correlation record #2", "recorded_at": "2026-12-26T00:00:00+00:00"},
        {"id": "c", "source": "attack:3", "target": "attack:4", "family": "published_attack_knowledge",
         "type": "uses", "confidence": None, "evidence": "Published ATT&CK knowledge."},
    ]
    result = summarize_campaign_evidence(edges)
    assert result["raw_edge_count"] == 3
    assert result["unique_edge_count"] == 2
    assert result["duplicate_observations_collapsed"] == 1
    assert result["assessed_correlation_count"] == 1
    assert result["context_only_edge_count"] == 1
    assert result["classification"] == "stronger_evidence_review"
