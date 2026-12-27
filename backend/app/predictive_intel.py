"""Explainable temporal trend analysis for predictive threat intelligence.

Projections are bounded extrapolations of observed early-warning scores. They are
not probabilities, forecasts of incidents, or evidence that an attack will occur.
"""
from datetime import datetime, timezone
import math


def _timestamp(value):
    if isinstance(value, datetime):
        stamp = value
    elif isinstance(value, (int, float)):
        try:
            stamp = datetime.fromtimestamp(float(value), timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    elif isinstance(value, str):
        try:
            stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
    else:
        return None
    if stamp.tzinfo is None:
        stamp = stamp.replace(tzinfo=timezone.utc)
    return stamp.astimezone(timezone.utc)


def _finite(value, low=0.0, high=100.0):
    try:
        number = float(value)
        return number if math.isfinite(number) and low <= number <= high else None
    except (TypeError, ValueError):
        return None


def analyze_trend(samples, horizon_hours=24, max_samples=48):
    """Analyze timestamped 0–100 scores with linear trend and acceleration checks."""
    horizon = max(1.0, min(168.0, float(horizon_hours)))
    parsed = []
    for item in samples or []:
        if not isinstance(item, dict):
            continue
        stamp = _timestamp(item.get("at") or item.get("created_at") or item.get("updated_at"))
        score = _finite(item.get("score"))
        if stamp is None or score is None:
            continue
        parsed.append((stamp, score, _finite(item.get("coverage"))))
    parsed.sort(key=lambda row: row[0])
    # Keep the newest observation for duplicate timestamps.
    deduped = {}
    for row in parsed:
        deduped[row[0]] = row
    parsed = list(deduped.values())[-max(3, min(200, int(max_samples))):]
    if len(parsed) < 3:
        return _insufficient(len(parsed), "At least three timestamped assessments are required.")

    origin = parsed[0][0]
    xs = [(row[0] - origin).total_seconds() / 3600.0 for row in parsed]
    ys = [row[1] for row in parsed]
    span = xs[-1] - xs[0]
    if span < 2.0:
        return _insufficient(len(parsed), "At least two hours of assessment history are required.")

    mean_x = sum(xs) / len(xs)
    mean_y = sum(ys) / len(ys)
    denominator = sum((x - mean_x) ** 2 for x in xs)
    slope = sum((x - mean_x) * (y - mean_y) for x, y in zip(xs, ys)) / denominator if denominator else 0.0
    intercept = mean_y - slope * mean_x
    fitted = [intercept + slope * x for x in xs]
    residual = sum((y - fit) ** 2 for y, fit in zip(ys, fitted)) / len(ys)
    volatility = math.sqrt(residual)
    projected = max(0.0, min(100.0, ys[-1] + slope * horizon))

    midpoint = len(parsed) // 2
    acceleration = None
    if midpoint >= 2 and len(parsed) - midpoint >= 2:
        first_x, first_y = xs[:midpoint], ys[:midpoint]
        second_x, second_y = xs[midpoint:], ys[midpoint:]
        def segment_slope(x_values, y_values):
            mx, my = sum(x_values) / len(x_values), sum(y_values) / len(y_values)
            den = sum((x - mx) ** 2 for x in x_values)
            return sum((x - mx) * (y - my) for x, y in zip(x_values, y_values)) / den if den else 0.0
        acceleration = segment_slope(second_x, second_y) - segment_slope(first_x, first_y)

    direction = "rising" if slope >= 0.15 else "declining" if slope <= -0.15 else "stable"
    signals = []
    if direction == "rising":
        signals.append({"key": "sustained_increase", "label": "Sustained increase",
                        "detail": f"Observed index trend is {slope:.2f} points/hour."})
    elif direction == "declining":
        signals.append({"key": "sustained_decrease", "label": "Sustained decrease",
                        "detail": f"Observed index trend is {slope:.2f} points/hour."})
    if acceleration is not None and acceleration >= 0.15:
        signals.append({"key": "positive_acceleration", "label": "Increase is accelerating",
                        "detail": f"Recent trend is {acceleration:.2f} points/hour steeper than the earlier segment."})
    elif acceleration is not None and acceleration <= -0.15:
        signals.append({"key": "negative_acceleration", "label": "Increase is decelerating",
                        "detail": f"Recent trend is {abs(acceleration):.2f} points/hour lower than the earlier segment."})

    coverages = [row[2] for row in parsed if row[2] is not None]
    coverage = round(sum(coverages) / len(coverages), 1) if coverages else None
    confidence = min(90.0, 20.0 + min(len(parsed), 12) * 4.0 + min(span, 48.0) * 0.5)
    confidence *= max(0.35, 1.0 - min(volatility, 30.0) / 45.0)
    if coverage is not None:
        confidence *= 0.5 + coverage / 200.0
    confidence = round(max(0.0, min(90.0, confidence)), 1)
    return {
        "status": "available", "direction": direction,
        "sample_count": len(parsed), "history_hours": round(span, 2),
        "current_score": round(ys[-1], 1), "trend_points_per_hour": round(slope, 4),
        "acceleration_points_per_hour": round(acceleration, 4) if acceleration is not None else None,
        "projected_score": round(projected, 1), "horizon_hours": horizon,
        "projection_delta": round(projected - ys[-1], 1),
        "confidence": confidence, "coverage": coverage,
        "volatility": round(volatility, 2), "signals": signals,
        "method": "bounded_linear_extrapolation_v1",
        "limitations": [
            "Projection extrapolates the recent observed index; it is not an incident probability or an attack prediction.",
            "Public-source volume, collection gaps, duplicated reporting and changing source coverage can distort trends.",
            "The projection is capped to the 0–100 index range and should be reviewed with its underlying evidence.",
        ],
    }


def _insufficient(count, reason):
    return {
        "status": "insufficient_history", "direction": "unassessed",
        "sample_count": count, "history_hours": 0.0, "current_score": None,
        "trend_points_per_hour": None, "acceleration_points_per_hour": None,
        "projected_score": None, "horizon_hours": 24.0, "projection_delta": None,
        "confidence": 0.0, "coverage": None, "volatility": None,
        "signals": [], "method": "bounded_linear_extrapolation_v1",
        "reason": reason,
        "limitations": ["Insufficient history is not interpreted as low threat."],
    }
