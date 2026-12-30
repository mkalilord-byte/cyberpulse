"""Bounded retrying HTTP client for idempotent intelligence-source requests.

Only collector ingestion and read-only internal API calls should use this client.
Do not use it for alert delivery (Telegram, email, or arbitrary webhooks), where
retrying a POST can create duplicate side effects.
"""
import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry


class BoundedSourceRetry(Retry):
    """Keep server-provided delays and exponential backoff within operational bounds."""

    def get_backoff_time(self):
        return min(super().get_backoff_time(), 30.0)

    def get_retry_after(self, response):
        value = super().get_retry_after(response)
        return min(value, 120.0) if value is not None else None


def build_source_session():
    retry = BoundedSourceRetry(
        total=3,
        connect=3,
        read=2,
        status=3,
        backoff_factor=0.8,
        status_forcelist=(429, 500, 502, 503, 504),
        allowed_methods=frozenset({"GET", "HEAD", "OPTIONS", "POST"}),
        respect_retry_after_header=True,
        raise_on_status=False,
    )
    adapter = HTTPAdapter(
        max_retries=retry,
        pool_connections=8,
        pool_maxsize=16,
        pool_block=True,
    )
    session = requests.Session()
    session.mount("https://", adapter)
    session.mount("http://", adapter)
    return session


_SOURCE_SESSION = build_source_session()


def source_get(url, **kwargs):
    """GET a source with bounded retries for transient transport/server errors."""
    return _SOURCE_SESSION.get(url, **kwargs)


def source_post(url, **kwargs):
    """POST an idempotent intelligence query with bounded transient retries."""
    return _SOURCE_SESSION.post(url, **kwargs)
