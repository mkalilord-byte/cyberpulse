from datetime import datetime, timedelta, timezone
from app.predictive_intel_v2 import analyze_trend_v2


def samples(values, step_hours=6, coverage=80):
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    return [{"at": (start + timedelta(hours=i * step_hours)).isoformat(),
             "score": value, "coverage": coverage} for i, value in enumerate(values)]


def test_v2_requires_three_unique_samples_and_two_hours():
    assert analyze_trend_v2(samples([10, 20], 6))["status"] == "insufficient_history"
    result = analyze_trend_v2(samples([10, 20, 30], 0.5))
    assert result["status"] == "insufficient_history"


def test_v2_robust_ensemble_projects_rising_index_with_uncertainty_band():
    result = analyze_trend_v2(samples([20, 25, 30, 35, 40, 45], 4))
    assert result["status"] == "available"
    assert result["direction"] == "rising"
    assert result["projected_score"] > result["current_score"]
    assert result["projection_lower"] <= result["projected_score"] <= result["projection_upper"]
    assert result["method"] == "theil_sen_ewma_ensemble_v2"
    assert result["quality_grade"] in {"A", "B", "C"}
    assert result["confidence"] > 0


def test_v2_outlier_resistance_and_model_disagreement_are_explained():
    rows = samples([20, 22, 24, 26, 28, 30, 92, 32], 3)
    result = analyze_trend_v2(rows)
    assert result["status"] == "available"
    assert result["projection_lower"] <= result["projection_upper"]
    assert any(item["key"] in {"model_disagreement", "high_volatility"} for item in result["signals"])


def test_v2_projection_is_bounded_and_horizon_is_clamped():
    result = analyze_trend_v2(samples([85, 90, 95, 98, 100], 6), horizon_hours=999)
    assert result["projected_score"] <= 100
    assert result["projection_upper"] <= 100
    assert result["horizon_hours"] == 168


def test_v2_deduplicates_timestamps_keeps_newest_and_handles_invalid_values():
    rows = samples([10, 20, 30, 40], 4)
    rows += [{"at": rows[-1]["at"], "score": 45, "coverage": 90},
             {"at": "bad-date", "score": 99}, {"at": "2026-01-03T00:00:00Z", "score": float("nan")}]
    result = analyze_trend_v2(rows)
    assert result["status"] == "available"
    assert result["sample_count"] == 4
    assert result["current_score"] == 45


def test_v2_missing_coverage_reduces_confidence_and_sets_quality_grade():
    rows = [{"at": item["at"], "score": item["score"]} for item in samples([20, 25, 30, 35], 4)]
    result = analyze_trend_v2(rows)
    assert result["coverage"] is None
    assert result["quality_grade"] == "C"
