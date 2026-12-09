"""Tests for keyless passive-intel helpers."""

from __future__ import annotations

import pytest

from decepticon.tools.research.passive_intel import _clean_domain, _normalize_host, _selected


def test_clean_domain_accepts_urls_and_hosts():
    assert _clean_domain("https://Example.COM/path?x=1") == "example.com"
    assert _clean_domain("sub.example.com:8443") == "sub.example.com"


@pytest.mark.parametrize("value", ["", "not a domain", "localhost", "http://"])
def test_clean_domain_rejects_invalid(value):
    with pytest.raises(ValueError):
        _clean_domain(value)


def test_normalize_host_filters_out_of_domain_and_wildcards():
    assert _normalize_host("*.api.example.com", "example.com") == "api.example.com"
    assert _normalize_host("Example.COM.", "example.com") == "example.com"
    assert _normalize_host("evil.example.net", "example.com") is None
    assert _normalize_host("", "example.com") is None


def test_selected_sources():
    available = {"a": 1, "b": 2}
    assert _selected("", available) == ["a", "b"]
    assert _selected("b,a", available) == ["b", "a"]
    with pytest.raises(ValueError):
        _selected("c", available)
