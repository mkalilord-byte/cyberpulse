import os

os.environ.setdefault("DATABASE_URL", "sqlite://")

import pytest
from fastapi import HTTPException

from app.watchlists import normalize_target, require_write_token


def test_cve_watchlist_target_is_normalized_and_validated():
    assert normalize_target("cve", "cve-2026-12345") == "CVE-2026-12345"
    with pytest.raises(HTTPException) as error:
        normalize_target("cve", "CVE-26-123")
    assert error.value.status_code == 422


def test_ioc_watchlist_target_normalizes_domain_case():
    assert normalize_target("ioc", "Example.COM") == "example.com"
    assert normalize_target("ioc", "https://Example.COM/Path") == "https://Example.COM/Path"


def test_watchlist_write_requires_configured_secret(monkeypatch):
    monkeypatch.delenv("WATCHLISTS_WRITE_TOKEN", raising=False)
    with pytest.raises(HTTPException) as error:
        require_write_token("anything")
    assert error.value.status_code == 503


def test_watchlist_write_token_is_checked(monkeypatch):
    monkeypatch.setenv("WATCHLISTS_WRITE_TOKEN", "test-secret")
    with pytest.raises(HTTPException) as error:
        require_write_token("wrong-secret")
    assert error.value.status_code == 403
    assert require_write_token("test-secret") is None
