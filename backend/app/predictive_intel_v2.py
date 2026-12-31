"""Robust, explainable trend analysis for early-warning index histories.

This module projects the observed index trajectory only. It does not predict
incidents, successful exploitation, compromise or attribution.
"""
from datetime import datetime, timezone
import math
from statistics import median


def _time(value):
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
    except (TypeError, ValueError, OverflowError):
        return None


def _insufficient(count, reason, horizon):
    return {
        "status": "insufficient_history", "direction": "unassessed",
        "sample_count": count, "history_hours": 0.0, "current_score": None,
        "smoothed_score": None, "trend_points_per_hour": None,
        "robust_slope_points_per_hour": None, "ols_slope_points_per_hour": None,
        "acceleration_points_per_hour": None, "projected_score": None,
        "projection_lower": None, "projection_upper": None,
        "projection_delta": None, "horizon_hours": horizon,
        "confidence": 0.0, "coverage": None, "volatility": None,
        "model_agreement": None, "quality_grade": "unassessed",
        "signals": [], "reason": reason, "method": "theil_sen_ewma_ensemble_v2",
        "limitations": [
            "Insufficient history is not interpreted as low threat.",
            "The projection concerns the observed index only, not a future incident or exploitation event.",
        ],
    }


def analyze_trend_v2(samples, horizon_hours=24, max_samples=48):
    """Blend robust Theil–Sen slope, OLS slope and EWMA level with bounded intervals."""
    try:
        horizon = max(1.0, min(168.0, float(horizon_hours)))
    except (TypeError, ValueError, OverflowError):
        horizon = 24.0

    parsed = []
    for item in samples or []:
        if not isinstance(item, dict):
            continue
        stamp = _time(item.get("at") or item.get("created_at") or item.get("updated_at"))
        score = _finite(item.get("score"))
        if stamp is None or score is None:
            continue
        parsed.append((stamp, score, _finite(item.get("coverage"))))
    parsed.sort(key=lambda row: row[0])
    deduped = {}
    for row in parsed:
        deduped[row[0]] = row
    try:
        cap = max(3, min(200, int(max_samples)))
    except (TypeError, ValueError, OverflowError):
        cap = 48
    parsed = list(deduped.values())[-cap:]
    if len(parsed) < 3:
        return _insufficient(len(parsed), "At least three unique timestamped assessments are required.", horizon)

    origin = parsed[0][0]
    xs = [(row[0] - origin).total_seconds() / 3600.0 for row in parsed]
    ys = [row[1] for row in parsed]
    span = xs[-1] - xs[0]
    if span < 2.0:
        return _insufficient(len(parsed), "At least two hours of assessment history are required.", horizon)

    mean_x = sum(xs) / len(xs)
    mean_y = sum(ys) / len(ys)
    denominator = sum((x - mean_x) ** 2 for x in xs)
    ols_slope = (
        sum((x - mean_x) * (y - mean_y) for x, y in zip(xs, ys)) / denominator
        if denominator else 0.0
    )

    pair_slopes = []
    for index, (x1, y1) in enumerate(zip(xs, ys)):
        for x2, y2 in zip(xs[index + 1:], ys[index + 1:]):
            delta_x = x2 - x1
            if delta_x > 0:
                pair_slopes.append((y2 - y1) / delta_x)
    robust_slope = median(pair_slopes) if pair_slopes else ols_slope
    same_direction = (
        (abs(robust_slope) < 0.15 and abs(ols_slope) < 0.15)
        or (robust_slope > 0 and ols_slope > 0)
        or (robust_slope < 0 and ols_slope < 0)
    )
    slope_gap = abs(ols_slope - robust_slope)
    slope_tolerance = max(0.25, 0.5 * max(abs(robust_slope), abs(ols_slope)))
    # Direction-only agreement hides isolated spikes: materially different slopes
    # must widen the outlook and be surfaced as an explicit model diagnostic.
    agreement = same_direction and slope_gap <= slope_tolerance
    slope = (0.7 * robust_slope) + (0.3 * ols_slope)

    alpha = 0.35
    smoothed = ys[0]
    for value in ys[1:]:
        smoothed = alpha * value + (1.0 - alpha) * smoothed
    smoothed = max(0.0, min(100.0, smoothed))
    projected = max(0.0, min(100.0, smoothed + slope * horizon))

    fitted_origin = median([y - robust_slope * x for x, y in zip(xs, ys)])
    residuals = [abs(y - (fitted_origin + robust_slope * x)) for x, y in zip(xs, ys)]
    volatility = median(residuals) * 1.4826

    midpoint = len(parsed) // 2
    acceleration = None
    if midpoint >= 2 and len(parsed) - midpoint >= 2:
        first_slopes = [
            (ys[j] - ys[i]) / (xs[j] - xs[i])
            for i in range(midpoint) for j in range(i + 1, midpoint)
            if xs[j] > xs[i]
        ]
        second_slopes = [
            (ys[j] - ys[i]) / (xs[j] - xs[i])
            for i in range(midpoint, len(parsed)) for j in range(i + 1, len(parsed))
            if xs[j] > xs[i]
        ]
        if first_slopes and second_slopes:
            acceleration = median(second_slopes) - median(first_slopes)

    direction = "rising" if slope >= 0.15 else "declining" if slope <= -0.15 else "stable"
    coverages = [row[2] for row in parsed if row[2] is not None]
    coverage = round(sum(coverages) / len(coverages), 1) if coverages else None

    median_spacing = median([xs[i] - xs[i - 1] for i in range(1, len(xs))])
    horizon_steps = max(1.0, horizon / max(0.25, median_spacing))
    coverage_penalty = 0.0 if coverage is None else max(0.0, (70.0 - coverage) / 10.0)
    uncertainty = max(1.5, volatility * 1.4826 + 0.8)
    uncertainty += (0.55 * math.sqrt(horizon_steps)) + coverage_penalty
    if len(parsed) < 6:
        uncertainty += 2.0
    if not agreement:
        uncertainty += 2.0
    lower = max(0.0, min(100.0, projected - uncertainty))
    upper = max(0.0, min(100.0, projected + uncertainty))

    confidence = min(92.0, 18.0 + min(len(parsed), 16) * 3.2 + min(span, 72.0) * 0.35)
    confidence *= max(0.30, 1.0 - min(volatility, 35.0) / 50.0)
    confidence *= 0.72 if coverage is None else 0.45 + coverage / 200.0
    confidence *= 1.0 if agreement else 0.82
    confidence = round(max(0.0, min(92.0, confidence)), 1)

    if len(parsed) >= 8 and span >= 12 and coverage is not None and coverage >= 70 and volatility <= 8 and agreement:
        quality = "A"
    elif len(parsed) >= 5 and span >= 6 and (coverage is None or coverage >= 40):
        quality = "B"
    else:
        quality = "C"

    signals = []
    if direction == "rising":
        signals.append({"key": "sustained_increase", "label": "Observed index is rising",
                        "detail": f"Robust/linear ensemble trend is {slope:.3f} index points per hour."})
    elif direction == "declining":
        signals.append({"key": "sustained_decrease", "label": "Observed index is declining",
                        "detail": f"Robust/linear ensemble trend is {slope:.3f} index points per hour."})
    if acceleration is not None and acceleration >= 0.15:
        signals.append({"key": "positive_acceleration", "label": "Recent increase is accelerating",
                        "detail": f"Recent segment slope is {acceleration:.3f} points/hour steeper than the earlier segment."})
    elif acceleration is not None and acceleration <= -0.15:
        signals.append({"key": "negative_acceleration", "label": "Recent increase is decelerating",
                        "detail": f"Recent segment slope is {abs(acceleration):.3f} points/hour lower than the earlier segment."})
    if not agreement:
        signals.append({"key": "model_disagreement", "label": "Trend methods disagree",
                        "detail": f"Robust and ordinary least-squares slopes differ materially ({robust_slope:.3f} vs {ols_slope:.3f} points/hour); the projection interval is widened."})
    if volatility >= 8:
        signals.append({"key": "high_volatility", "label": "Observed index is volatile",
                        "detail": f"Median absolute trend deviation is {volatility:.1f} points; interpret the projection cautiously."})
    if coverage is None or coverage < 40:
        signals.append({"key": "limited_coverage", "label": "Limited evidence coverage",
                        "detail": "Coverage is missing or below 40%; model confidence is reduced."})

    return {
        "status": "available", "direction": direction,
        "sample_count": len(parsed), "history_hours": round(span, 2),
        "current_score": round(ys[-1], 1), "smoothed_score": round(smoothed, 1),
        "trend_points_per_hour": round(slope, 4),
        "robust_slope_points_per_hour": round(robust_slope, 4),
        "ols_slope_points_per_hour": round(ols_slope, 4),
        "acceleration_points_per_hour": round(acceleration, 4) if acceleration is not None else None,
        "projected_score": round(projected, 1),
        "projection_lower": round(lower, 1), "projection_upper": round(upper, 1),
        "projection_delta": round(projected - ys[-1], 1),
        "horizon_hours": horizon, "confidence": confidence,
        "coverage": coverage, "volatility": round(volatility, 2),
        "model_agreement": bool(agreement), "quality_grade": quality,
        "uncertainty_half_width": round(uncertainty, 2),
        "method": "theil_sen_ewma_ensemble_v2",
        "signals": signals,
        "limitations": [
            "Projection describes a bounded extrapolation of the observed early-warning index, not incident or exploit probability.",
            "The uncertainty interval is a heuristic model-dispersion band, not a statistically calibrated confidence interval.",
            "Reporting volume, source outages, duplicates, changing coverage and collector cadence can distort index trends.",
            "A rising index is a prioritisation signal; it is not evidence that an attack will occur.",
        ],
    }
