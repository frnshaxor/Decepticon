"""Endpoint catalog — persistent inventory of discovered HTTP endpoints.

Each endpoint is keyed by ``METHOD + normalized URL`` and carries the
canonical (parameterized) path pattern, extracted parameters, testing
status, sources and notes. The catalog lives at
``<workspace>/recon/endpoints.json`` and is written atomically.

The catalog is bookkeeping only: it performs no network I/O and does not
gate access to any target.
"""

from __future__ import annotations

import hashlib
import json
import os
import threading
import time
from pathlib import Path
from typing import Any

from langchain_core.tools import tool

from decepticon_core.utils.url import (
    extract_canonical_pattern,
    normalize_url,
    parse_url_components,
)

TESTING_STATUSES = (
    "not_tested",
    "in_progress",
    "tested",
    "confirmed",
    "not_an_issue",
    "blocked",
)

_lock = threading.Lock()


def _json(data: Any) -> str:
    return json.dumps(data, indent=2, default=str, ensure_ascii=False)


def _workspace() -> Path:
    return Path(os.environ.get("DECEPTICON_WORKSPACE_PATH", "/workspace"))


def _catalog_path() -> Path:
    return _workspace() / "recon" / "endpoints.json"


def _empty_catalog() -> dict[str, Any]:
    return {"version": 1, "next_id": 1, "endpoints": {}}


def _load_catalog() -> dict[str, Any]:
    path = _catalog_path()
    if not path.exists():
        return _empty_catalog()
    try:
        data = json.loads(path.read_text("utf-8"))
    except (OSError, json.JSONDecodeError):
        return _empty_catalog()
    if not isinstance(data, dict) or "endpoints" not in data:
        return _empty_catalog()
    data.setdefault("version", 1)
    data.setdefault("next_id", 1)
    return data


def _save_catalog(data: dict[str, Any]) -> None:
    path = _catalog_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2, default=str), "utf-8")
    os.replace(tmp, path)


def endpoint_key(method: str, normalized_url: str) -> str:
    """Stable opaque key for one method + normalized URL pair."""
    raw = f"{method.upper()} {normalized_url}".encode()
    return hashlib.sha1(raw).hexdigest()[:16]


def extract_parameters(
    canonical_path: str,
    query: dict[str, list[str]],
    extra: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Collect path-template, query and caller-supplied parameters.

    ``canonical_path`` is the parameterized pattern (``/users/{id}``), so
    template names are visible even though the concrete URL has values.
    """
    params: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()

    for seg in canonical_path.split("/"):
        if seg.startswith("{") and seg.endswith("}"):
            name, location, example = seg[1:-1], "path", ""
            if (location, name) not in seen:
                seen.add((location, name))
                params.append({"name": name, "location": location, "example": example})

    for name in sorted(query):
        values = query[name]
        if ("query", name) in seen:
            continue
        seen.add(("query", name))
        params.append(
            {
                "name": name,
                "location": "query",
                "example": values[0] if values else "",
            }
        )

    for item in extra or []:
        if not isinstance(item, dict) or not item.get("name"):
            continue
        name = str(item["name"])
        location = str(item.get("location") or "body")
        if (location, name) in seen:
            continue
        seen.add((location, name))
        params.append(
            {
                "name": name,
                "location": location,
                "example": str(item.get("example") or ""),
            }
        )
    return params


def register_endpoint(
    catalog: dict[str, Any],
    url: str,
    *,
    method: str = "GET",
    source: str = "",
    notes: str = "",
    parameters: list[dict[str, Any]] | None = None,
    tags: list[str] | None = None,
    now: float | None = None,
) -> tuple[dict[str, Any], dict[str, Any], bool]:
    """Insert or refresh an endpoint. Returns ``(catalog, record, created)``."""
    normalized = normalize_url(url)
    if not normalized:
        raise ValueError("url must contain a host")
    method = (method or "GET").strip().upper()
    _, host, path, query = parse_url_components(normalized)
    canonical = extract_canonical_pattern(path)
    key = endpoint_key(method, normalized)
    timestamp = now if now is not None else time.time()

    endpoints = catalog.setdefault("endpoints", {})
    existing = endpoints.get(key)
    if existing is not None:
        existing["last_seen"] = timestamp
        if source and source not in existing.setdefault("sources", []):
            existing["sources"].append(source)
        if notes:
            existing["notes"] = notes
        for tag in tags or []:
            if tag and tag not in existing.setdefault("tags", []):
                existing["tags"].append(tag)
        merged = {f"{p['location']}:{p['name']}" for p in existing.get("parameters", [])}
        for param in extract_parameters(canonical, query, parameters):
            if f"{param['location']}:{param['name']}" not in merged:
                existing.setdefault("parameters", []).append(param)
        return catalog, existing, False

    record = {
        "id": f"EP-{int(catalog.get('next_id', 1)):06d}",
        "key": key,
        "method": method,
        "url": normalized,
        "host": host,
        "path": path,
        "canonical_pattern": canonical,
        "parameters": extract_parameters(canonical, query, parameters),
        "testing_status": "not_tested",
        "tags": sorted({t for t in (tags or []) if t}),
        "sources": [source] if source else [],
        "notes": notes,
        "first_seen": timestamp,
        "last_seen": timestamp,
    }
    endpoints[key] = record
    catalog["next_id"] = int(catalog.get("next_id", 1)) + 1
    return catalog, record, True


def find_pattern_matches(
    catalog: dict[str, Any],
    url: str,
    *,
    method: str = "GET",
) -> list[dict[str, Any]]:
    """Endpoints sharing this URL's canonical pattern (same method)."""
    normalized = normalize_url(url)
    if not normalized:
        return []
    _, _, path, _ = parse_url_components(normalized)
    pattern = extract_canonical_pattern(path)
    method = (method or "GET").strip().upper()
    return [
        ep
        for ep in catalog.get("endpoints", {}).values()
        if ep.get("method") == method and ep.get("canonical_pattern") == pattern
    ]


def catalog_stats(catalog: dict[str, Any]) -> dict[str, Any]:
    endpoints = list(catalog.get("endpoints", {}).values())
    by_status: dict[str, int] = {}
    by_host: dict[str, int] = {}
    patterns: dict[str, int] = {}
    for ep in endpoints:
        status = ep.get("testing_status", "not_tested")
        by_status[status] = by_status.get(status, 0) + 1
        host = ep.get("host", "")
        by_host[host] = by_host.get(host, 0) + 1
        pat = f"{ep.get('method')} {ep.get('canonical_pattern')}"
        patterns[pat] = patterns.get(pat, 0) + 1
    return {
        "total": len(endpoints),
        "by_status": by_status,
        "by_host": by_host,
        "distinct_patterns": len(patterns),
        "parameterized_patterns": sum(1 for p in patterns if "{" in p),
    }


@tool
def endpoint_register(
    url: str,
    method: str = "GET",
    source: str = "",
    notes: str = "",
    parameters_json: str = "[]",
    tags: str = "",
) -> str:
    """Register a discovered endpoint in the engagement endpoint catalog.

    WHEN TO USE: After finding a URL during recon, crawling, proxying or
    manual testing. Re-registering the same method+URL refreshes
    ``last_seen`` and merges new parameters/sources instead of creating a
    duplicate. The catalog is stored at ``recon/endpoints.json``.

    Args:
        url: Full URL (scheme optional).
        method: HTTP method, default GET.
        source: Where it came from (tool name, file, agent).
        notes: Free-form notes.
        parameters_json: JSON list of extra params, e.g. [{"name": "id", "location": "body"}].
        tags: Comma-separated tags.
    """
    try:
        extra = json.loads(parameters_json or "[]")
    except json.JSONDecodeError:
        return _json({"error": "parameters_json is not valid JSON"})
    if not isinstance(extra, list):
        return _json({"error": "parameters_json must be a JSON list"})

    tag_list = [t.strip() for t in tags.split(",") if t.strip()]
    with _lock:
        catalog = _load_catalog()
        try:
            catalog, record, created = register_endpoint(
                catalog,
                url,
                method=method,
                source=source,
                notes=notes,
                parameters=extra,
                tags=tag_list,
            )
        except ValueError as exc:
            return _json({"error": str(exc)})
        _save_catalog(catalog)

    return _json({"created": created, "endpoint": record})


@tool
def endpoint_list(
    status: str = "",
    host: str = "",
    query: str = "",
    limit: int = 50,
) -> str:
    """List catalog endpoints, optionally filtered.

    Args:
        status: One of not_tested, in_progress, tested, confirmed, not_an_issue, blocked.
        host: Exact host filter.
        query: Case-insensitive substring match on URL, notes or tags.
        limit: Maximum records returned (default 50).
    """
    with _lock:
        catalog = _load_catalog()
    needle = query.strip().lower()
    results = []
    for ep in catalog.get("endpoints", {}).values():
        if status and ep.get("testing_status") != status:
            continue
        if host and ep.get("host") != host.lower():
            continue
        if needle:
            haystack = " ".join(
                [
                    ep.get("url", ""),
                    ep.get("notes", ""),
                    " ".join(ep.get("tags", [])),
                    " ".join(ep.get("sources", [])),
                ]
            ).lower()
            if needle not in haystack:
                continue
        results.append(ep)
    results.sort(key=lambda e: e.get("last_seen", 0), reverse=True)
    return _json({"count": len(results), "endpoints": results[: max(1, limit)]})


@tool
def endpoint_update(
    endpoint_id: str,
    testing_status: str = "",
    notes: str = "",
    tags: str = "",
) -> str:
    """Update testing status, notes or tags on a catalog endpoint.

    Args:
        endpoint_id: Human ID (EP-000001) or the record key.
        testing_status: not_tested, in_progress, tested, confirmed, not_an_issue or blocked.
        notes: Replacement notes (empty keeps the existing value).
        tags: Comma-separated tags to add.
    """
    if testing_status and testing_status not in TESTING_STATUSES:
        return _json(
            {"error": f"invalid status: {testing_status}", "valid": list(TESTING_STATUSES)}
        )
    target = endpoint_id.strip().upper()
    with _lock:
        catalog = _load_catalog()
        found = None
        for ep in catalog.get("endpoints", {}).values():
            if ep.get("id", "").upper() == target or ep.get("key") == endpoint_id:
                found = ep
                break
        if found is None:
            return _json({"error": f"endpoint not found: {endpoint_id}"})
        if testing_status:
            found["testing_status"] = testing_status
        if notes:
            found["notes"] = notes
        for tag in (t.strip() for t in tags.split(",")):
            if tag and tag not in found.setdefault("tags", []):
                found["tags"].append(tag)
        found["last_seen"] = time.time()
        _save_catalog(catalog)
    return _json({"updated": True, "endpoint": found})


@tool
def endpoint_duplicates(url: str, method: str = "GET") -> str:
    """Find catalog endpoints sharing this URL's canonical path pattern.

    WHEN TO USE: Before testing a newly discovered URL to see whether the
    same endpoint shape (/users/{id}) was already tested under another
    concrete value (/users/123).

    Args:
        url: URL to check.
        method: HTTP method.
    """
    with _lock:
        catalog = _load_catalog()
    matches = find_pattern_matches(catalog, url, method=method)
    return _json(
        {
            "canonical_pattern": extract_canonical_pattern(
                parse_url_components(normalize_url(url))[2]
            )
            if normalize_url(url)
            else "",
            "matches": matches,
            "count": len(matches),
        }
    )


@tool
def endpoint_stats() -> str:
    """Summarize the endpoint catalog: totals, statuses, hosts, patterns."""
    with _lock:
        catalog = _load_catalog()
    return _json(catalog_stats(catalog))


ENDPOINT_TOOLS = [
    endpoint_register,
    endpoint_list,
    endpoint_update,
    endpoint_duplicates,
    endpoint_stats,
]
