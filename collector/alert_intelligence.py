"""Evidence-aware alert scoring and stable correlation keys for CyberPulse."""
import hashlib
import math
import re
from urllib.parse import urlsplit

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.I)
SEVERITY_BASE = {"critical": 78.0, "high": 63.0, "medium": 46.0, "low": 28.0, "info": 12.0, "informational": 12.0}


def _number(value):
    try:
        result = float(value)
        return result if math.isfinite(result) else None
    except (TypeError, ValueError):
        return None


def _evidence_values(evidence):
    return [item for item in evidence or [] if isinstance(item, dict)]


def _first_numeric(items, *keys):
    for item in items:
        for key in keys:
            value = _number(item.get(key))
            if value is not None:
                return value
    return None


def assess_alert_priority(category, severity, title, message, evidence=None):
    """Return a bounded 0–100 triage index and human-readable evidence reasons.

    Missing evidence contributes nothing; the result is a triage index, not a probability.
    """
    category_text = str(category or "").casefold()
    blob = " ".join([str(title or ""), str(message or "")] +
                    [str(value) for item in _evidence_values(evidence) for value in item.values()]).casefold()
    items = _evidence_values(evidence)
    score = SEVERITY_BASE.get(str(severity or "info").casefold(), 12.0)
    reasons = ["Base severity: " + str(severity or "info").casefold()]

    if "cisa kev" in blob or "known exploited vulnerability" in category_text:
        score += 12
        reasons.append("CISA KEV / known-exploitation evidence (+12)")
    if "exploit-db" in blob or "public exploit reference" in category_text:
        score += 5
        reasons.append("Public exploit reference (+5; not proof of in-the-wild exploitation)")

    cvss = _first_numeric(items, "cvss_score", "cvss")
    if cvss is None:
        match = re.search(r"cvss\s*(?:score)?\s*[:=]?\s*(10(?:\.0)?|[0-9](?:\.[0-9])?)", blob)
        cvss = _number(match.group(1)) if match else None
    if cvss is not None and 0 <= cvss <= 10:
        bonus = min(8.0, cvss * 0.8)
        score += bonus
        reasons.append("CVSS %.1f evidence (+%.1f)" % (cvss, bonus))

    epss = _first_numeric(items, "epss_score", "epss")
    if epss is None:
        match = re.search(r"epss\s*(?:score)?\s*[:=]?\s*(0?\.\d+)", blob)
        epss = _number(match.group(1)) if match else None
    if epss is not None and 0 <= epss <= 1:
        bonus = min(8.0, epss * 8.0)
        score += bonus
        reasons.append("EPSS %.1f%% evidence (+%.1f)" % (epss * 100, bonus))

    reputation = _first_numeric(items, "reputation_score", "reputation")
    if reputation is None:
        match = re.search(r"reputation(?:_score)?\s*[:=]\s*(\d+(?:\.\d+)?)", blob)
        reputation = _number(match.group(1)) if match else None
    confidence = _first_numeric(items, "confidence_score", "confidence")
    if confidence is None:
        match = re.search(r"confidence(?:_score)?\s*[:=]\s*(\d+(?:\.\d+)?)", blob)
        confidence = _number(match.group(1)) if match else None
    if reputation is not None and 0 <= reputation <= 100:
        bonus = min(8.0, reputation * 0.08)
        score += bonus
        reasons.append("IOC reputation %.0f/100 (+%.1f)" % (reputation, bonus))
    if confidence is not None and 0 <= confidence <= 100:
        bonus = min(5.0, confidence * 0.05)
        score += bonus
        reasons.append("Evidence confidence %.0f/100 (+%.1f)" % (confidence, bonus))

    source_count = _first_numeric(items, "source_count", "sources_count")
    if source_count is None:
        match = re.search(r"sources?\s*[:=]\s*([^;\n]+)", blob)
        if match:
            source_count = len({part.strip() for part in re.split(r"\s*[|,]\s*", match.group(1)) if part.strip()})
    if source_count is not None and source_count > 1:
        bonus = min(5.0, (source_count - 1) * 2.0)
        score += bonus
        reasons.append("Independent source corroboration (+%.1f)" % bonus)

    early_warning_score = _first_numeric(items, "early_warning_score")
    if early_warning_score is not None and "early_warning" in category_text and 0 <= early_warning_score <= 100:
        bonus = min(20.0, early_warning_score * 0.2)
        score += bonus
        reasons.append("Early-warning convergence index %.1f (+%.1f)" % (early_warning_score, bonus))

    risk_delta = _first_numeric(items, "alert_delta", "delta")
    if risk_delta is not None and "strategic_risk_delta" in category_text:
        bonus = min(8.0, abs(risk_delta) * 0.5)
        score += bonus
        reasons.append("Material strategic risk movement (+%.1f)" % bonus)

    score = round(min(100.0, max(0.0, score)), 1)
    band = "critical" if score >= 85 else "high" if score >= 70 else "medium" if score >= 45 else "low"
    return {"priority_score": score, "priority_band": band, "priority_reasons": reasons}


def alert_correlation_key(category, title, message, hypothesis_id=None, evidence=None, identity=None):
    """Build a stable entity key so related observations can enrich one active alert."""
    category_text = str(category or "alert").casefold()
    title_text = str(title or "")
    message_text = str(message or "")
    items = _evidence_values(evidence)

    if hypothesis_id:
        anchor = "campaign:" + str(hypothesis_id).casefold()
    elif "strategic_risk_delta" in category_text:
        value = next((str(item.get("identity")) for item in items if item.get("identity")), str(identity or title_text))
        anchor = "risk:" + value.casefold()
    elif "early_warning" in category_text:
        anchor = "early-warning:global"
    elif "vulnerability" in category_text or "exploit" in category_text or "cve-" in title_text.casefold():
        match = CVE_RE.search(title_text + " " + message_text)
        if not match:
            for item in items:
                match = CVE_RE.search(" ".join(str(v) for v in item.values()))
                if match:
                    break
        if match:
            anchor = "cve:" + match.group(0).casefold()
        else:
            anchor = "vulnerability:" + hashlib.sha256((str(identity or title_text)).encode()).hexdigest()[:32]
    elif "high-confidence ioc" in category_text:
        value = title_text.strip().casefold()
        if value.startswith(("http://", "https://")):
            parsed = urlsplit(value)
            value = parsed.netloc + parsed.path
        anchor = "ioc:" + value[:420]
    elif "campaign" in category_text or str(identity or "").casefold().startswith("campaign:"):
        anchor = "campaign:" + str(identity or title_text).casefold()[:420]
    else:
        seed = str(identity or title_text).strip().casefold()
        anchor = "alert:" + category_text[:80] + ":" + hashlib.sha256(seed.encode()).hexdigest()[:32]
    return anchor[:512]
