from app.operations import metrics_payload


def test_prometheus_metrics_are_low_cardinality_and_non_negative():
    result = metrics_payload(12, 4, 8)
    assert "cyberpulse_events_total 12" in result
    assert "cyberpulse_iocs_total 4" in result
    assert "cyberpulse_collector_runs_total 8" in result
    assert "source=" not in result


def test_prometheus_metrics_normalize_negative_counts():
    result = metrics_payload(-1, 0, -5)
    assert "cyberpulse_events_total 0" in result
    assert "cyberpulse_collector_runs_total 0" in result
