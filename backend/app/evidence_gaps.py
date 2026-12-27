"""Coverage-aware investigation prioritization for entities lacking recorded correlations."""
from __future__ import annotations


def _number(value):
    try:
        number = float(value)
        if number != number or number in (float("inf"), float("-inf")):
            return None
        return max(0.0, min(100.0, number))
    except (TypeError, ValueError, OverflowError):
        return None


def _severity_score(value):
    return {
        "critical": 95.0, "high": 80.0, "medium": 55.0,
        "moderate": 55.0, "low": 30.0, "informational": 10.0,
        "info": 10.0,
    }.get(str(value or "").casefold())


def assess_gap_priority(node):
    """Return a transparent, coverage-aware review priority; never an attribution."""
    kind = node.get("kind")
    details = node.get("details") or {}
    components = {}
    weights = {}

    if kind == "vulnerability":
        cvss_raw = _number(details.get("cvss"))
        cvss = min(100.0, cvss_raw * 10.0) if cvss_raw is not None else None
        epss = _number(float(details["epss"]) * 100) if details.get("epss") is not None else None
        severity = _severity_score(details.get("severity"))
        if cvss is not None:
            components["cvss"] = cvss
            weights["cvss"] = 0.65
        if epss is not None:
            components["epss"] = epss
            weights["epss"] = 0.35
        if not components and severity is not None:
            components["severity"] = severity
            weights["severity"] = 1.0
    elif kind == "ioc":
        for key, weight in (("reputation", 0.45), ("confidence", 0.25), ("freshness", 0.20)):
            value = _number(details.get("confidence" if key == "confidence" else key))
            if value is not None:
                components[key] = value
                weights[key] = weight
        source_count = _number(details.get("source_count"))
        if source_count is not None:
            components["source_diversity"] = min(100.0, source_count * 20.0)
            weights["source_diversity"] = 0.10

    total_weight = sum(weights.values())
    if not total_weight:
        return {
            "score": None, "band": "unassessed", "coverage": 0,
            "components": {}, "interpretation": "Insufficient measurable public evidence to rank this entity.",
        }
    score = round(sum(components[key] * weights[key] for key in components) / total_weight, 1)
    coverage = round(total_weight * 100)
    band = "urgent_review" if score >= 80 else "high_review" if score >= 60 else "standard_review" if score >= 35 else "low_review"
    return {
        "score": score, "band": band, "coverage": coverage,
        "components": {key: round(value, 1) for key, value in components.items()},
        "interpretation": "Coverage-aware heuristic for investigation queue ordering; not a probability, confirmed compromise or attribution.",
    }
