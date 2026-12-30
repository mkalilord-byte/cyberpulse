"""Small, deterministic circuit-breaker policy for collector source runs."""
from datetime import datetime, timezone


def circuit_is_open(recent_runs, now, failure_threshold=3, cooldown_seconds=1800):
    """Return True when the newest N runs all failed within the cooldown window.

    recent_runs must be ordered newest-first and contain (status, finished_at) pairs.
    A skipped/successful run closes the failure streak. Naive timestamps are treated
    as UTC to match the collector's persisted timestamp convention.
    """
    threshold = max(1, int(failure_threshold))
    cooldown = max(0, int(cooldown_seconds))
    if cooldown == 0 or len(recent_runs) < threshold:
        return False
    latest = recent_runs[:threshold]
    if any(status != "failed" for status, _ in latest):
        return False
    last_failure = latest[0][1]
    if last_failure is None:
        return False
    if last_failure.tzinfo is None:
        last_failure = last_failure.replace(tzinfo=timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    elapsed = (now - last_failure).total_seconds()
    return 0 <= elapsed < cooldown
