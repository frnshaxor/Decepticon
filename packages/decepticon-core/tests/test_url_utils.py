"""Tests for decepticon_core.utils.url."""

from __future__ import annotations

from decepticon_core.utils.url import (
    extract_canonical_pattern,
    normalize_path,
    normalize_url,
    parse_url_components,
)


def test_normalize_path_collapses_and_resolves():
    assert normalize_path("//api//v1/./users/../items/") == "/api/v1/items"
    assert normalize_path("") == "/"
    assert normalize_path("relative/path") == "/relative/path"


def test_normalize_path_keeps_case_and_encoding():
    assert normalize_path("/API/Users/%2F") == "/API/Users/%2F"


def test_canonical_pattern_numeric_uuid_hex():
    assert extract_canonical_pattern("/api/users/123") == "/api/users/{id}"
    assert (
        extract_canonical_pattern("/files/e9a2b8e0-1c3b-4b2e-a5a4-9e32a67e8891") == "/files/{uuid}"
    )
    assert extract_canonical_pattern("/orders/507f1f77bcf86cd799439011/items/2") == (
        "/orders/{id}/items/{id}"
    )


def test_canonical_pattern_long_opaque_token():
    assert extract_canonical_pattern("/reset/a1b2c3d4e5f6g7h8i9j0k1l2") == "/reset/{token}"


def test_canonical_pattern_keeps_static_prefixes_and_slugs():
    assert extract_canonical_pattern("/api/v1/users") == "/api/v1/users"
    # Human-readable slug must not be parameterized.
    assert (
        extract_canonical_pattern("/reports/quarterly-summary-2025")
        == "/reports/quarterly-summary-2025"
    )


def test_canonical_pattern_tokenization_is_configurable():
    path = "/objects/abcdefghijklmnopqrstuvwx"
    assert extract_canonical_pattern(path) == "/objects/{token}"
    assert extract_canonical_pattern(path, tokenize_opaque_segments=False) == path
    assert (
        extract_canonical_pattern(path, token_min_length=30) == "/objects/abcdefghijklmnopqrstuvwx"
    )


def test_parse_url_components_strips_default_ports():
    scheme, host, path, query = parse_url_components("HTTPS://Example.COM:443/a//b/?x=1&x=2&y=")
    assert scheme == "https"
    assert host == "example.com"
    assert path == "/a/b"
    assert query == {"x": ["1", "2"], "y": [""]}


def test_parse_url_components_defaults_to_https():
    scheme, host, path, _ = parse_url_components("example.com/login")
    assert (scheme, host, path) == ("https", "example.com", "/login")


def test_normalize_url_sorts_query():
    assert normalize_url("http://Example.com:80/b?z=2&a=3&a=1") == (
        "http://example.com/b?a=1&a=3&z=2"
    )
    assert normalize_url("example.com") == "https://example.com/"
    assert normalize_url("") == ""
