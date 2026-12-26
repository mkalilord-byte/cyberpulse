"""Pure, explainable IOC reputation scoring helpers."""
from datetime import datetime, timezone
import math

SOURCE_RELIABILITY = {
    "threatfox": 88.0,
    "urlhaus": 82.0,
    "malwarebazaar": 90.0,
}
UNKNOWN_SOURCE_RELIABILITY = 60.0


def _bounded(value, default=50.0):
    try:
        number = float(value)
    except (TypeError, ValueError):
        return default
    if not math.isfinite(number):
        return default
    return min(100.0, max(0.0, number))


def score_ioc_reputation(source_names, feed_confidence, observed_at, now=None):
    """Return bounded reputation components plus evidence and coverage metadata.

    Unknown sources receive a neutral provisional value and are explicitly counted;
    they must not be mistaken for an assessed source reliability rating.
    """
    now = now or datetime.now(timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)

    names = []
    seen_names = set()
    for raw in source_names or []:
        name = str(raw or "").strip()
        key = name.casefold()
        if name and key not in seen_names:
            names.append(name)
            seen_names.add(key)
    if not names:
        names = ["unknown"]

    known_values = []
    unknown_sources = []
    for name in names:
        reliability = SOURCE_RELIABILITY.get(name.casefold())
        if reliability is None:
            unknown_sources.append(name)
            reliability = UNKNOWN_SOURCE_RELIABILITY
        known_values.append(reliability)

    reliability = sum(known_values) / len(known_values)
    confidence = _bounded(feed_confidence, 50.0)

    if observed_at is None:
        age_days = None
        freshness = 50.0
        freshness_basis = "missing_timestamp_neutral"
    else:
        if observed_at.tzinfo is None:
            observed_at = observed_at.replace(tzinfo=timezone.utc)
        age_days = max(0.0, (now - observed_at).total_seconds() / 86400.0)
        freshness = 100.0 * math.pow(0.5, age_days / 30.0)
        freshness_basis = "observation_timestamp"

    corroboration = min(100.0, 55.0 + 20.0 * (len(names) - 1))
    reputation = 0.45 * confidence + 0.25 * reliability + 0.20 * freshness + 0.10 * corroboration
    confidence_score = 0.70 * confidence + 0.30 * reliability
    assessed_count = len(names) - len(unknown_sources)

    return {
        "reputation_score": round(_bounded(reputation), 1),
        "confidence_score": round(_bounded(confidence_score), 1),
        "freshness_score": round(_bounded(freshness), 1),
        "source_count": len(names),
        "evidence": {
            "feed_confidence": round(confidence, 1),
            "source_reliability": round(reliability, 1),
            "freshness": round(freshness, 1),
            "corroboration": round(corroboration, 1),
            "age_days": round(age_days, 1) if age_days is not None else None,
            "source_count": len(names),
            "assessed_source_count": assessed_count,
            "unknown_sources": unknown_sources,
            "source_reliability_coverage": round(100.0 * assessed_count / len(names), 1),
            "freshness_basis": freshness_basis,
            "unknown_source_policy": "neutral provisional value 60/100; explicitly marked as unassessed",
            "formula": "45% feed confidence + 25% source reliability + 20% freshness + 10% corroboration",
        },
    }
