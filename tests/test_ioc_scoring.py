from datetime import datetime, timedelta, timezone
import math

from ioc_scoring import score_ioc_reputation


NOW = datetime(2026, 12, 26, 12, 0, tzinfo=timezone.utc)


def test_known_sources_are_case_insensitive_and_deduplicated():
    result = score_ioc_reputation(
        ["ThreatFox", "threatfox", "URLhaus"], 90,
        NOW - timedelta(days=30), now=NOW,
    )
    assert result["source_count"] == 2
    assert result["evidence"]["assessed_source_count"] == 2
    assert result["evidence"]["source_reliability_coverage"] == 100
    assert result["evidence"]["unknown_sources"] == []


def test_unknown_sources_are_explicitly_unassessed():
    result = score_ioc_reputation(["NewFeed"], 80, NOW, now=NOW)
    assert result["evidence"]["unknown_sources"] == ["NewFeed"]
    assert result["evidence"]["source_reliability_coverage"] == 0
    assert result["evidence"]["source_reliability"] == 60


def test_missing_timestamp_uses_neutral_freshness_and_discloses_it():
    result = score_ioc_reputation(["ThreatFox"], 80, None, now=NOW)
    assert result["freshness_score"] == 50
    assert result["evidence"]["age_days"] is None
    assert result["evidence"]["freshness_basis"] == "missing_timestamp_neutral"


def test_invalid_confidence_is_neutral_and_non_finite_scores_never_escape():
    result = score_ioc_reputation(["ThreatFox"], float("nan"), NOW, now=NOW)
    assert result["evidence"]["feed_confidence"] == 50
    for value in (result["reputation_score"], result["confidence_score"], result["freshness_score"]):
        assert math.isfinite(value)
        assert 0 <= value <= 100


def test_future_timestamp_is_clamped_to_zero_age():
    result = score_ioc_reputation(["ThreatFox"], 80, NOW + timedelta(days=3), now=NOW)
    assert result["evidence"]["age_days"] == 0
    assert result["freshness_score"] == 100
