import os
import sys
from pathlib import Path

os.environ.setdefault("DATABASE_URL", "sqlite://")
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "collector"))

from external_surface import _domains, _ips, collect_external_surface


def test_external_surface_domains_are_normalized_and_validated(monkeypatch):
    monkeypatch.setenv("EXTERNAL_SURFACE_DOMAINS",
        "Example.COM,*.sub.example.com,invalid_domain,localhost,example.com")
    assert _domains() == ["example.com", "sub.example.com"]


def test_external_surface_ip_scope_accepts_only_valid_ip_addresses(monkeypatch):
    monkeypatch.setenv("EXTERNAL_SURFACE_IPS", "8.8.8.8,2001:4860:4860::8888,10.0.0.1,not-an-ip,8.8.8.8")
    assert _ips() == ["8.8.8.8", "2001:4860:4860::8888"]


def test_external_surface_collection_skips_without_explicit_scope(monkeypatch):
    monkeypatch.delenv("EXTERNAL_SURFACE_DOMAINS", raising=False)
    monkeypatch.delenv("EXTERNAL_SURFACE_IPS", raising=False)
    result = collect_external_surface(None)
    assert result is False


def test_external_surface_scope_is_bounded(monkeypatch):
    monkeypatch.setenv("EXTERNAL_SURFACE_DOMAINS",
        ",".join(f"host{i}.example.com" for i in range(150)))
    assert len(_domains()) == 100
