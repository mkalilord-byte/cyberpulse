"""Operational data-quality assessment for the CyberPulse intelligence inventory."""
from statistics import fmean


_DIMENSIONS = (
    ("event_timestamp_coverage", "events_published_at_coverage", 15.0),
    ("vulnerability_cvss_coverage", "vulnerabilities_cvss_coverage", 20.0),
    ("vulnerability_epss_coverage", "vulnerabilities_epss_coverage", 20.0),
    ("ioc_scoring_coverage", "iocs_scoring_coverage", 20.0),
    ("ioc_freshness_coverage", "iocs_freshness_coverage", 15.0),
)


def assess_data_quality(metrics, sources):
    """Return a transparent, coverage-based quality score and actionable findings.

    Missing dimensions are excluded rather than treated as zero. Intentionally skipped
    and not-yet-run sources do not reduce source availability.
    """
    dimensions = {}
    weighted_values = []
    total_weight = 0.0
    findings = []

    for name, metric_key, weight in _DIMENSIONS:
        value = metrics.get(metric_key)
        if value is None:
            continue
        score = max(0.0, min(100.0, float(value)))
        dimensions[name] = round(score, 1)
        weighted_values.append((score, weight))
        total_weight += weight
        if score < 90.0:
            findings.append({
                "code": name,
                "severity": "warning" if score >= 70.0 else "high",
                "score": round(score, 1),
                "message": f"{name.replace('_', ' ')} is {score:.1f}%.",
            })

    completed_sources = [
        item for item in sources if item.get("status") in {"success", "failed", "stale"}
    ]
    if completed_sources:
        healthy = sum(1 for item in completed_sources if item.get("status") == "success")
        source_score = 100.0 * healthy / len(completed_sources)
        dimensions["source_availability"] = round(source_score, 1)
        weighted_values.append((source_score, 10.0))
        total_weight += 10.0
        for item in completed_sources:
            if item.get("status") in {"failed", "stale"}:
                findings.append({
                    "code": "source_" + item.get("status"),
                    "severity": "warning" if item.get("status") == "stale" else "high",
                    "source": item.get("name"),
                    "message": f"Source {item.get('name')} is {item.get('status')}.",
                })

    if not weighted_values or total_weight <= 0:
        return {"score": None, "band": "unassessed", "dimensions": dimensions, "findings": findings}

    score = sum(value * weight for value, weight in weighted_values) / total_weight
    band = "excellent" if score >= 95 else "good" if score >= 85 else "fair" if score >= 70 else "degraded"
    return {
        "score": round(score, 1),
        "band": band,
        "dimensions": dimensions,
        "findings": findings,
        "method": "weighted observed coverage; unavailable dimensions excluded",
    }
