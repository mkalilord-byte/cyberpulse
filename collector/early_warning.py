"""Deterministic, evidence-led early-warning scoring for CyberPulse.

This is an analyst triage heuristic, not a predictive model or probability.
Only measured signals contribute; missing metrics never become negative evidence.
"""
import math

BANDS = ((75, "critical"), (55, "high"), (35, "elevated"), (0, "watch"))


def _count(metrics, key):
    try:
        value = float((metrics or {}).get(key, 0) or 0)
        if not math.isfinite(value) or value < 0:
            return 0.0
        return value
    except (TypeError, ValueError):
        return 0.0


def assess_early_warning(metrics, volume_multiplier=2.5, alert_threshold=65):
    """Score cross-family threat acceleration on a bounded 0–100 scale."""
    m = metrics or {}
    event_count = _count(m, "event_count_24h")
    baseline = _count(m, "baseline_events_daily")
    kev = _count(m, "kev_added_24h")
    critical = _count(m, "critical_vulns_24h")
    high_iocs = _count(m, "high_confidence_iocs_24h")
    high_epss = _count(m, "high_epss_vulns_24h")
    public_exploits = _count(m, "public_exploit_refs_24h")
    campaigns = _count(m, "active_campaigns_24h")
    rising_risk_entities = _count(m, "rising_risk_entities_24h")
    sources = _count(m, "active_sources_24h")
    families = _count(m, "signal_families_24h")

    signals = []
    score = 0.0
    if baseline >= 3 and event_count >= max(5, baseline * max(1.5, float(volume_multiplier))):
        ratio = event_count / baseline
        points = min(25.0, 12.0 + max(0.0, ratio - volume_multiplier) * 5.0)
        score += points
        signals.append({
            "key": "event_volume_surge", "label": "Threat reporting surge",
            "points": round(points, 1),
            "detail": f"{event_count:.0f} events in 24h versus a {baseline:.1f}/day prior baseline ({ratio:.1f}×).",
        })
    if kev >= 1:
        points = min(30.0, 18.0 + (kev - 1) * 4.0)
        score += points
        signals.append({
            "key": "new_kev", "label": "New known-exploited vulnerabilities",
            "points": round(points, 1),
            "detail": f"{kev:.0f} CISA KEV entries were first collected in the last 24h.",
        })
    if critical >= 2:
        points = min(20.0, 8.0 + (critical - 2) * 4.0)
        score += points
        signals.append({
            "key": "critical_vulnerabilities", "label": "Critical vulnerability concentration",
            "points": round(points, 1),
            "detail": f"{critical:.0f} newly collected vulnerability records have CVSS ≥ 9.0.",
        })
    if high_epss >= 1:
        points = min(15.0, 8.0 + (high_epss - 1) * 2.0)
        score += points
        signals.append({
            "key": "high_epss_vulnerabilities", "label": "High EPSS vulnerability activity",
            "points": round(points, 1),
            "detail": f"{high_epss:.0f} distinct vulnerability identifiers have EPSS ≥ 0.5 in the last 24h.",
        })
    if public_exploits >= 1:
        points = min(10.0, 5.0 + (public_exploits - 1) * 1.5)
        score += points
        signals.append({
            "key": "public_exploit_references", "label": "Public exploit references emerging",
            "points": round(points, 1),
            "detail": f"{public_exploits:.0f} distinct vulnerability identifiers have a new Exploit-DB reference; this is not confirmation of exploitation in the wild.",
        })
    if high_iocs >= 3:
        points = min(18.0, 6.0 + (high_iocs - 3) * 3.0)
        score += points
        signals.append({
            "key": "high_confidence_iocs", "label": "High-reputation IOC emergence",
            "points": round(points, 1),
            "detail": f"{high_iocs:.0f} newly ingested IOCs meet the configured high-reputation threshold.",
        })
    if campaigns >= 2:
        points = min(20.0, 10.0 + (campaigns - 2) * 5.0)
        score += points
        signals.append({
            "key": "campaign_acceleration", "label": "Campaign hypotheses strengthening",
            "points": round(points, 1),
            "detail": f"{campaigns:.0f} campaign hypotheses are emerging or strengthening in the last 24h.",
        })
    if rising_risk_entities >= 2:
        points = min(20.0, 10.0 + (rising_risk_entities - 2) * 3.0)
        score += points
        signals.append({
            "key": "strategic_risk_acceleration", "label": "Strategic risk accelerating across entities",
            "points": round(points, 1),
            "detail": f"{rising_risk_entities:.0f} monitored entities show rising strategic-risk indices in the latest snapshot.",
        })
    if sources >= 3 and families >= 3:
        score += 15.0
        signals.append({
            "key": "cross_source_corroboration", "label": "Cross-source signal convergence",
            "points": 15.0,
            "detail": f"Evidence spans {sources:.0f} distinct sources and {families:.0f} signal families.",
        })

    score = round(min(100.0, max(0.0, score)), 1)
    band = next(name for threshold, name in BANDS if score >= threshold)
    coverage = round(min(100.0, min(sources, 5) * 12.0 + min(families, 5) * 8.0), 1)
    confidence = round(min(95.0, 25.0 + len(signals) * 12.0 + min(sources, 5) * 4.0), 1)
    threshold = max(0.0, min(100.0, float(alert_threshold)))
    return {
        "score": score,
        "band": band,
        "confidence": confidence,
        "coverage": coverage,
        "signals": signals,
        "alert_eligible": score >= threshold and confidence >= 50.0 and len(signals) >= 2,
        "baseline_mature": baseline >= 3.0,
        "method_version": "early-warning-v2",
    }
