"""Evidence-backed cURL PoC generation.

Builds a reproducible command from a recorded request instead of
letting a model invent one. Missing fields are rendered as
``NOT PROVIDED`` so a report never claims data that was not captured.
Shell arguments are quoted with :func:`shlex.quote`.
"""

from __future__ import annotations

import json
import shlex
from typing import Any
from urllib.parse import urlencode, urlsplit, urlunsplit

from langchain_core.tools import tool

NOT_PROVIDED = "NOT PROVIDED"

_METHODS_WITH_BODY = {"POST", "PUT", "PATCH", "DELETE"}


def _json(data: Any) -> str:
    return json.dumps(data, indent=2, default=str, ensure_ascii=False)


def append_query(url: str, query: dict[str, Any] | None) -> str:
    """Append query parameters, preserving existing ones."""
    if not query:
        return url
    parts = urlsplit(url)
    pairs = []
    for key, value in query.items():
        if isinstance(value, (list, tuple)):
            pairs.extend((key, str(v)) for v in value)
        else:
            pairs.append((key, str(value)))
    extra = urlencode(pairs)
    merged = f"{parts.query}&{extra}" if parts.query else extra
    return urlunsplit((parts.scheme, parts.netloc, parts.path, merged, parts.fragment))


def build_curl_command(
    method: str,
    url: str,
    headers: dict[str, Any] | None = None,
    body: str = "",
    *,
    query: dict[str, Any] | None = None,
    include_headers: bool = True,
    insecure: bool = False,
) -> str:
    """Render a single-line, copy-pasteable cURL command."""
    method = (method or "GET").strip().upper()
    target = append_query((url or "").strip(), query)
    if not target:
        raise ValueError("url is required to build a PoC")

    parts = ["curl", "-sS", "-i", "-X", shlex.quote(method), shlex.quote(target)]
    if insecure:
        parts.append("-k")
    for key, value in (headers or {}).items():
        if value is None or value == "":
            continue
        parts.extend(["-H", shlex.quote(f"{key}: {value}")])
    if body:
        parts.extend(["--data-raw", shlex.quote(body)])
    elif method in _METHODS_WITH_BODY:
        parts.extend(["--data-raw", shlex.quote("")])
    return " ".join(parts)


def summarize_request(request: dict[str, Any]) -> dict[str, Any]:
    """Extract a normalized request view from a finding/request record."""
    nested = request.get("request")
    req: dict[str, Any] = nested if isinstance(nested, dict) else request
    method = str(req.get("method") or request.get("method") or "GET").upper()
    url = str(req.get("url") or request.get("url") or "")
    headers = req.get("headers") or request.get("headers") or {}
    if isinstance(headers, str):
        try:
            headers = json.loads(headers)
        except json.JSONDecodeError:
            headers = {}
    body = req.get("body") or request.get("body") or ""
    if not isinstance(body, str):
        body = json.dumps(body, default=str)
    return {"method": method, "url": url, "headers": headers, "body": body}


@tool
def generate_curl_poc(
    method: str,
    url: str,
    headers_json: str = "{}",
    body: str = "",
    query_json: str = "{}",
    insecure: bool = False,
) -> str:
    """Build a reproducible cURL command from a recorded request.

    WHEN TO USE: When writing a finding or bug-bounty report and the raw
    request was captured. Never invent headers or bodies: pass only what
    was observed, and omit the rest.

    Args:
        method: HTTP method.
        url: Full request URL.
        headers_json: JSON object of observed request headers.
        body: Raw request body.
        query_json: JSON object of query parameters to append.
        insecure: Add -k (only for self-signed test targets).
    """
    try:
        headers = json.loads(headers_json or "{}")
        query = json.loads(query_json or "{}")
    except json.JSONDecodeError as exc:
        return _json({"error": f"invalid JSON: {exc}"})
    if not isinstance(headers, dict) or not isinstance(query, dict):
        return _json({"error": "headers_json and query_json must be JSON objects"})
    try:
        command = build_curl_command(
            method,
            url,
            headers,
            body,
            query=query,
            insecure=insecure,
        )
    except ValueError as exc:
        return _json({"error": str(exc)})

    return _json(
        {
            "curl": command,
            "method": method.upper(),
            "url": url,
            "headers": list(headers),
            "has_body": bool(body),
        }
    )


@tool
def generate_finding_poc(finding_json: str) -> str:
    """Build a cURL PoC from a finding record's captured request.

    Accepts a finding object with a ``request`` sub-object (method, url,
    headers, body) or those fields at the top level.

    Args:
        finding_json: JSON string of the finding/request record.
    """
    try:
        record = json.loads(finding_json or "{}")
    except json.JSONDecodeError as exc:
        return _json({"error": f"invalid JSON: {exc}"})
    if not isinstance(record, dict):
        return _json({"error": "finding_json must be a JSON object"})

    request = summarize_request(record)
    curl = (
        build_curl_command(request["method"], request["url"], request["headers"], request["body"])
        if request["url"]
        else NOT_PROVIDED
    )
    return _json(
        {
            "title": record.get("title", NOT_PROVIDED),
            "severity": record.get("severity", NOT_PROVIDED),
            "method": request["method"],
            "url": request["url"] or NOT_PROVIDED,
            "header_count": len(request["headers"]),
            "body_captured": bool(request["body"]),
            "curl": curl,
        }
    )


POC_BUILDER_TOOLS = [generate_curl_poc, generate_finding_poc]
