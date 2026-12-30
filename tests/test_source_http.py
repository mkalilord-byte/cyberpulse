from types import SimpleNamespace

from source_http import BoundedSourceRetry, build_source_session


def test_source_session_retries_transient_http_failures():
    session = build_source_session()
    retry = session.get_adapter("https://").max_retries

    assert retry.total == 3
    assert retry.connect == 3
    assert retry.read == 2
    assert retry.status == 3
    assert retry.backoff_factor == 0.8
    assert retry.status_forcelist == frozenset({429, 500, 502, 503, 504})
    assert retry.respect_retry_after_header is True


def test_source_session_retries_only_explicitly_idempotent_methods():
    session = build_source_session()
    retry = session.get_adapter("https://").max_retries

    assert retry.allowed_methods == frozenset({"GET", "HEAD", "OPTIONS", "POST"})


def test_source_retry_caps_server_retry_after_delay():
    session = build_source_session()
    retry = session.get_adapter("https://").max_retries

    assert isinstance(retry, BoundedSourceRetry)
    assert retry.get_retry_after(SimpleNamespace(headers={"Retry-After": "600"})) == 120.0
