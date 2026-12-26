"""Deterministic IOC lifecycle classification.

Lifecycle labels describe observation freshness only. They are not a verdict that
an indicator is benign, malicious, or currently active on a network.
"""
from datetime import datetime, timedelta, timezone


def classify_ioc_lifecycle(first_seen=None, last_seen=None, updated_at=None, now=None):
    """Return a freshness state and transparent age metadata for an IOC."""
    now = now or datetime.now(timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)

    observed = last_seen or first_seen or updated_at
    if observed is None:
        return {
            "status": "unknown",
            "reference_time": None,
            "age_days": None,
            "basis": "no_observation_timestamp",
            "threshold_days": {"fresh": 7, "aging": 30, "stale": 90},
        }
    if observed.tzinfo is None:
        observed = observed.replace(tzinfo=timezone.utc)
    age_seconds = max(0.0, (now - observed).total_seconds())
    age_days = round(age_seconds / 86400, 2)
    if age_days <= 7:
        status = "fresh"
    elif age_days <= 30:
        status = "aging"
    elif age_days <= 90:
        status = "stale"
    else:
        status = "expired"
    basis = "last_seen" if last_seen else "first_seen" if first_seen else "updated_at"
    return {
        "status": status,
        "reference_time": observed.isoformat(),
        "age_days": age_days,
        "basis": basis,
        "threshold_days": {"fresh": 7, "aging": 30, "stale": 90},
    }
