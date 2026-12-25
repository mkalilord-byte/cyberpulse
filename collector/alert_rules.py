"""Pure, deterministic rules for proactive CyberPulse vulnerability alerts.

These classifications prioritize public-source evidence; they are not incident verdicts.
"""
import math


def _get(record, key, default=None):
    if isinstance(record, dict):
        return record.get(key, default)
    return getattr(record, key, default)


def _finite_number(value):
    try:
        number = float(value)
        return number if math.isfinite(number) else None
    except (TypeError, ValueError):
        return None


def assess_vulnerability_alert(event, min_cvss=9.0, min_epss=0.50):
    """Return a transparent alert assessment, or None when no configured trigger applies."""
    if (_get(event, "category", "") or "").casefold() != "vulnerability":
        return None

    source = (_get(event, "source_name", "") or "").casefold()
    is_kev = "cisa kev" in source
    is_exploit_reference = "exploit-db" in source
    cvss = _finite_number(_get(event, "cvss_score"))
    epss = _finite_number(_get(event, "epss_score"))
    reasons = []

    if is_kev:
        reasons.append("CISA KEV: vulnerability listed as known exploited in the wild")
    if is_exploit_reference:
        reasons.append(
            "Exploit-DB public exploit reference: this does not establish exploitation in the wild"
        )
    cvss_trigger = cvss is not None and cvss >= float(min_cvss)
    if cvss_trigger:
        reasons.append("CVSS %.1f meets configured threshold %.1f" % (cvss, float(min_cvss)))
    if epss is not None and epss >= float(min_epss):
        reasons.append("EPSS %.1f%% meets configured threshold %.1f%%" % (epss * 100, float(min_epss) * 100))

    if not reasons:
        return None

    category = (
        "known exploited vulnerability" if is_kev
        else "public exploit reference" if is_exploit_reference
        else "priority vulnerability"
    )
    severity = "critical" if is_kev or (cvss_trigger and cvss is not None and cvss >= 9.0) else "high"
    return {
        "category": category,
        "severity": severity,
        "reasons": reasons,
        "cve": _get(event, "external_id"),
        "cvss_score": cvss,
        "epss_score": epss,
        "known_exploited": is_kev,
        "public_exploit_reference": is_exploit_reference,
        "methodology": (
            "CISA KEV is known-exploitation evidence; Exploit-DB is a public exploit reference; "
            "CVSS and EPSS are separate prioritization signals."
        ),
    }


def format_alert_message(severity, title, message, evidence=None, max_length=3900):
    """Render a concise, newline-safe message with deduplicated source references."""
    lines = ["CyberPulse | " + str(severity or "info").upper(), str(title or ""), str(message or "")]
    seen = set()
    for item in evidence or []:
        if not isinstance(item, dict):
            continue
        url = item.get("url") or item.get("reference")
        if not url or url in seen:
            continue
        seen.add(url)
        label = item.get("label") or item.get("signal") or "Source"
        lines.append(str(label) + ": " + str(url))
    return "\\n".join(lines)[:max(1, int(max_length))]
