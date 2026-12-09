"""Tests for web misconfiguration probes and checklist helpers."""

from __future__ import annotations

import base64
import json

import pytest

from decepticon.capabilities.checklists import build_checklist, detect_endpoint_profile
from decepticon.tools.web.probes import _absolute, _mmh3_32, _origin, _shodan_favicon_hash


def test_mmh3_known_vectors():
    assert _mmh3_32(b"") == 0
    assert _mmh3_32(b"hello") == 613153351
    assert _mmh3_32(b"hello", seed=42) == _mmh3_32(b"hello", seed=42) != 613153351


def test_shodan_favicon_hash_uses_base64_lines():
    raw = b"\x00\x01\x02favicon"
    assert _shodan_favicon_hash(raw) == _mmh3_32(base64.encodebytes(raw))


def test_origin_and_absolute_helpers():
    assert _origin("https://example.com/a/b?x=1") == "https://example.com"
    assert _origin("example.com/a") == "https://example.com"
    assert _absolute("example.com") == "https://example.com"
    assert _absolute("http://example.com") == "http://example.com"


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("https://x/graphql", "GRAPHQL"),
        ("https://x/api/upload/avatar", "FILE_UPLOAD"),
        ("https://x/login", "AUTHENTICATION"),
        ("https://x/admin/users", "ADMIN"),
        ("https://x/api/users", "REST_API"),
    ],
)
def test_detect_endpoint_profile(url, expected):
    assert detect_endpoint_profile(url) == expected


def test_build_checklist_groups_and_validates():
    report = build_checklist("https://x/login")
    assert report["profile"] == "AUTHENTICATION"
    assert report["item_count"] == len(report["items"])
    assert "AUTHENTICATION" in report["categories"]
    assert set(report["by_category"]) == set(report["categories"])

    forced = build_checklist("https://x/anything", profile="graphql")
    assert forced["profile"] == "GRAPHQL"

    with pytest.raises(ValueError):
        build_checklist("https://x", profile="does-not-exist")


def test_endpoint_checklist_tool_returns_json():
    from decepticon.tools.web.probes import endpoint_checklist

    data = json.loads(endpoint_checklist.invoke({"url": "https://x/api/users"}))
    assert data["profile"] == "REST_API"
    error = json.loads(endpoint_checklist.invoke({"url": "https://x", "profile": "bogus"}))
    assert "error" in error
