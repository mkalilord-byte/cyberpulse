from datetime import datetime, timedelta, timezone

from source_circuit_breaker import circuit_is_open


def test_circuit_opens_after_consecutive_recent_failures():
    now = datetime.now(timezone.utc)
    recent = [("failed", now - timedelta(minutes=2)),
              ("failed", now - timedelta(minutes=17)),
              ("failed", now - timedelta(minutes=32))]

    assert circuit_is_open(recent, now, failure_threshold=3, cooldown_seconds=1800)


def test_circuit_stays_closed_when_failure_streak_is_interrupted():
    now = datetime.now(timezone.utc)
    recent = [("failed", now - timedelta(minutes=2)),
              ("success", now - timedelta(minutes=17)),
              ("failed", now - timedelta(minutes=32))]

    assert not circuit_is_open(recent, now, failure_threshold=3, cooldown_seconds=1800)


def test_circuit_closes_after_cooldown_expires():
    now = datetime.now(timezone.utc)
    recent = [("failed", now - timedelta(minutes=45)),
              ("failed", now - timedelta(minutes=50)),
              ("failed", now - timedelta(minutes=55))]

    assert not circuit_is_open(recent, now, failure_threshold=3, cooldown_seconds=1800)


def test_circuit_does_not_open_without_enough_history():
    now = datetime.now(timezone.utc)
    assert not circuit_is_open([("failed", now)], now, failure_threshold=3, cooldown_seconds=1800)
