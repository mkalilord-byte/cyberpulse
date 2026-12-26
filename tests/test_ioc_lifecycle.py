from datetime import datetime, timedelta, timezone

from backend.app.ioc_lifecycle import classify_ioc_lifecycle


NOW = datetime(2026, 12, 26, 12, 0, tzinfo=timezone.utc)


def test_lifecycle_uses_last_seen_over_other_timestamps():
    result = classify_ioc_lifecycle(
        first_seen=NOW - timedelta(days=100),
        last_seen=NOW - timedelta(days=2),
        updated_at=NOW,
        now=NOW,
    )
    assert result["status"] == "fresh"
    assert result["basis"] == "last_seen"
    assert result["age_days"] == 2


def test_lifecycle_boundaries_are_inclusive():
    assert classify_ioc_lifecycle(last_seen=NOW - timedelta(days=7), now=NOW)["status"] == "fresh"
    assert classify_ioc_lifecycle(last_seen=NOW - timedelta(days=30), now=NOW)["status"] == "aging"
    assert classify_ioc_lifecycle(last_seen=NOW - timedelta(days=90), now=NOW)["status"] == "stale"
    assert classify_ioc_lifecycle(last_seen=NOW - timedelta(days=91), now=NOW)["status"] == "expired"


def test_lifecycle_falls_back_to_first_seen_then_updated_at():
    first = classify_ioc_lifecycle(first_seen=NOW - timedelta(days=10), now=NOW)
    updated = classify_ioc_lifecycle(updated_at=NOW - timedelta(days=40), now=NOW)
    assert (first["status"], first["basis"]) == ("aging", "first_seen")
    assert (updated["status"], updated["basis"]) == ("stale", "updated_at")


def test_lifecycle_without_dates_is_unknown():
    result = classify_ioc_lifecycle(now=NOW)
    assert result["status"] == "unknown"
    assert result["age_days"] is None


def test_future_timestamps_do_not_create_negative_age():
    result = classify_ioc_lifecycle(last_seen=NOW + timedelta(days=2), now=NOW)
    assert result["age_days"] == 0
    assert result["status"] == "fresh"
