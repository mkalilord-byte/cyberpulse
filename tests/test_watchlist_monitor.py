import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "collector"))

from watchlist_monitor import evaluate_watchlists


class EngineMustNotBeUsed:
    def begin(self):
        raise AssertionError("database must not be accessed when monitoring is disabled")


def test_watchlist_monitoring_can_be_disabled(monkeypatch):
    monkeypatch.setenv("WATCHLISTS_MONITORING_ENABLED", "false")
    assert evaluate_watchlists(EngineMustNotBeUsed(), lambda *args: {}) == 0


def test_watchlist_monitoring_defaults_to_enabled(monkeypatch):
    monkeypatch.delenv("WATCHLISTS_MONITORING_ENABLED", raising=False)
    class EmptyEngine:
        def begin(self):
            class Context:
                def __enter__(self):
                    class Connection:
                        def execute(self, *_args, **_kwargs):
                            class Result:
                                def mappings(self):
                                    return self
                                def all(self):
                                    return []
                            return Result()
                    return Connection()
                def __exit__(self, *_args):
                    return False
            return Context()
    assert evaluate_watchlists(EmptyEngine(), lambda *args: {}) == 0
