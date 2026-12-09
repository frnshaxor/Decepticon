"""Tests for the endpoint catalog tool module."""

from __future__ import annotations

import json

from decepticon.tools.research.endpoints import (
    _empty_catalog,
    catalog_stats,
    endpoint_key,
    extract_parameters,
    find_pattern_matches,
    register_endpoint,
)


def test_extract_parameters_path_query_extra():
    params = extract_parameters(
        "/users/{id}/files/{uuid}",
        {"q": ["needle"], "page": ["1", "2"]},
        [{"name": "role", "location": "body", "example": "admin"}],
    )
    keys = {(p["location"], p["name"]) for p in params}
    assert ("path", "id") in keys
    assert ("path", "uuid") in keys
    assert ("query", "q") in keys
    assert ("query", "page") in keys
    assert ("body", "role") in keys


def test_register_endpoint_creates_then_merges():
    catalog = _empty_catalog()
    catalog, record, created = register_endpoint(
        catalog,
        "https://Example.com:443/users/123?q=a",
        source="httpx",
        parameters=[{"name": "role", "location": "body"}],
        tags=["api"],
        now=100.0,
    )
    assert created is True
    assert record["id"] == "EP-000001"
    assert record["host"] == "example.com"
    assert record["path"] == "/users/123"
    assert record["canonical_pattern"] == "/users/{id}"
    assert record["testing_status"] == "not_tested"
    assert record["first_seen"] == record["last_seen"] == 100.0
    assert record["key"] == endpoint_key("GET", "https://example.com/users/123?q=a")

    catalog, merged, created_again = register_endpoint(
        catalog,
        "https://example.com/users/123?q=a",
        source="katana",
        tags=["crawled"],
        parameters=[{"name": "page", "location": "query"}],
        now=200.0,
    )
    assert created_again is False
    assert merged["id"] == record["id"]
    assert merged["last_seen"] == 200.0
    assert merged["first_seen"] == 100.0
    assert set(merged["sources"]) == {"httpx", "katana"}
    names = {(p["location"], p["name"]) for p in merged["parameters"]}
    assert ("query", "page") in names
    assert len(catalog["endpoints"]) == 1


def test_register_endpoint_method_is_part_of_identity():
    catalog = _empty_catalog()
    catalog, get_ep, _ = register_endpoint(catalog, "https://example.com/users/1", method="GET")
    catalog, post_ep, created = register_endpoint(
        catalog, "https://example.com/users/1", method="post"
    )
    assert created is True
    assert get_ep["key"] != post_ep["key"]
    assert post_ep["method"] == "POST"


def test_find_pattern_matches_clusters_concrete_ids():
    catalog = _empty_catalog()
    catalog, _, _ = register_endpoint(catalog, "https://example.com/api/users/123")
    catalog, _, _ = register_endpoint(catalog, "https://example.com/api/users/456")
    catalog, _, _ = register_endpoint(catalog, "https://example.com/api/orders/1")

    matches = find_pattern_matches(catalog, "https://example.com/api/users/999")
    assert len(matches) == 2
    assert {m["path"] for m in matches} == {"/api/users/123", "/api/users/456"}
    assert find_pattern_matches(catalog, "https://example.com/api/users/999", method="POST") == []


def test_catalog_stats():
    catalog = _empty_catalog()
    catalog, ep, _ = register_endpoint(catalog, "https://a.example.com/users/1")
    ep["testing_status"] = "tested"
    catalog, _, _ = register_endpoint(catalog, "https://a.example.com/users/2")
    catalog, _, _ = register_endpoint(catalog, "https://b.example.com/login")

    stats = catalog_stats(catalog)
    assert stats["total"] == 3
    assert stats["by_status"]["tested"] == 1
    assert stats["by_host"]["a.example.com"] == 2
    assert stats["distinct_patterns"] == 2
    assert stats["parameterized_patterns"] == 1


def test_endpoint_tools_roundtrip(tmp_path, monkeypatch):
    monkeypatch.setenv("DECEPTICON_WORKSPACE_PATH", str(tmp_path))
    from decepticon.tools.research.endpoints import (
        endpoint_list,
        endpoint_register,
        endpoint_stats,
        endpoint_update,
    )

    out = json.loads(
        endpoint_register.invoke({"url": "https://example.com/login", "method": "POST"})
    )
    assert out["created"] is True
    endpoint_id = out["endpoint"]["id"]

    out = json.loads(
        endpoint_update.invoke({"endpoint_id": endpoint_id, "testing_status": "tested"})
    )
    assert out["updated"] is True
    assert out["endpoint"]["testing_status"] == "tested"

    bad = json.loads(endpoint_update.invoke({"endpoint_id": endpoint_id, "testing_status": "nope"}))
    assert "error" in bad

    listing = json.loads(endpoint_list.invoke({"status": "tested"}))
    assert listing["count"] == 1

    stats = json.loads(endpoint_stats.invoke({}))
    assert stats["total"] == 1
    assert (tmp_path / "recon" / "endpoints.json").exists()
