"""Coverage and freshness classification for vulnerability enrichment."""
from datetime import datetime, timezone, timedelta


def assess_enrichment_quality(record, now=None, stale_after_days=2):
    now = now or datetime.now(timezone.utc)
    checked = record.get("checked_at")
    if checked and checked.tzinfo is None:
        checked = checked.replace(tzinfo=timezone.utc)
    nvd = bool(record.get("nvd_last_modified") or record.get("cvss_vector")
               or record.get("nvd_description") or record.get("cwe_ids"))
    epss = record.get("epss_score") is not None or record.get("epss_percentile") is not None
    missing = []
    if not nvd: missing.append("NVD metadata")
    if not epss: missing.append("FIRST EPSS")
    coverage = round((int(nvd) + int(epss)) * 50)
    if checked and now - checked > timedelta(days=stale_after_days):
        status = "stale"
    elif nvd and epss:
        status = "complete"
    elif nvd or epss:
        status = "partial"
    else:
        status = "pending"
    age_seconds = max(0, int((now - checked).total_seconds())) if checked else None
    return {
        "status": status, "coverage_percent": coverage,
        "nvd_available": nvd, "epss_available": epss,
        "missing_sources": missing, "checked_at": checked,
        "age_seconds": age_seconds, "stale_after_days": stale_after_days,
    }
