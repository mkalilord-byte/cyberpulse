from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
from app.predictive_intel import analyze_trend


def samples(values, step_hours=6):
    from datetime import datetime, timedelta, timezone
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    return [{"at": (start + timedelta(hours=i * step_hours)).isoformat(),
             "score": value, "coverage": 80} for i, value in enumerate(values)]


def test_insufficient_history_is_unassessed_not_zero():
    result = analyze_trend(samples([20, 30], 6))
    assert result["status"] == "insufficient_history"
    assert result["projected_score"] is None
    assert result["confidence"] == 0


def test_sustained_increase_projects_bounded_score_and_explains_signal():
    result = analyze_trend(samples([20, 25, 30, 35, 40]))
    assert result["status"] == "available"
    assert result["direction"] == "rising"
    assert result["projected_score"] > result["current_score"]
    assert result["projected_score"] <= 100
    assert any(item["key"] == "sustained_increase" for item in result["signals"])
    assert result["confidence"] > 0


def test_declining_trend_and_acceleration_are_detected():
    result = analyze_trend(samples([70, 65, 60, 50, 35]))
    assert result["direction"] == "declining"
    assert result["projected_score"] < result["current_score"]
    assert any(item["key"] == "negative_acceleration" for item in result["signals"])


def test_invalid_samples_and_duplicate_timestamps_are_handled():
    rows = samples([10, 20, 30, 40])
    rows += [{"at": rows[-1]["at"], "score": 45}, {"at": "bad-date", "score": 99},
             {"at": "2026-01-03T00:00:00Z", "score": float("nan")}]
    result = analyze_trend(rows)
    assert result["status"] == "available"
    assert result["sample_count"] == 4
    assert result["current_score"] == 45


def test_projection_is_clamped_and_horizon_is_bounded():
    result = analyze_trend(samples([80, 90, 95, 100]), horizon_hours=999)
    assert result["projected_score"] == 100
    assert result["horizon_hours"] == 168


def test_missing_coverage_does_not_break_trend():
    rows = [{"at": item["at"], "score": item["score"]} for item in samples([10, 20, 30])]
    assert analyze_trend(rows)["status"] == "available"
