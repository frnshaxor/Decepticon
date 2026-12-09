"""Deterministic web misconfiguration probes.

Cheap, high-signal checks that complement template scanners: security
headers, CORS, HTTP methods, sensitive paths, host-header handling,
redirect chains, favicon fingerprinting and endpoint checklists.

Every probe is self-contained and reports evidence (status, headers,
matched marker) instead of a bare verdict. A 401/403 is reported as
*protected*, never as an exposure.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import re
import time
from typing import Any
from urllib.parse import urljoin, urlsplit, urlunsplit

import httpx
from langchain_core.tools import tool

from decepticon.capabilities.checklists import build_checklist

_TIMEOUT = 15.0
_MAX_TEXT = 200_000
_UA = "Mozilla/5.0 (X11; Linux x86_64) misconfig-probe/1.0"


def _json(data: Any) -> str:
    return json.dumps(data, indent=2, default=str, ensure_ascii=False)


def _origin(url: str) -> str:
    parts = urlsplit(url if "://" in url else "https://" + url)
    return urlunsplit((parts.scheme or "https", parts.netloc, "", "", ""))


def _absolute(url: str) -> str:
    return url if "://" in url else "https://" + url.lstrip("/")


async def _request(
    client: httpx.AsyncClient,
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    content: bytes | None = None,
    follow_redirects: bool = True,
) -> dict[str, Any]:
    started = time.monotonic()
    try:
        resp = await client.request(
            method,
            url,
            headers=headers,
            content=content,
            timeout=_TIMEOUT,
            follow_redirects=follow_redirects,
        )
    except httpx.HTTPError as exc:
        return {
            "url": url,
            "method": method,
            "error": f"{type(exc).__name__}: {exc}",
            "elapsed_ms": round((time.monotonic() - started) * 1000),
        }
    text = resp.text[:_MAX_TEXT]
    return {
        "url": str(resp.url),
        "method": method,
        "status": resp.status_code,
        "headers": {k.lower(): v for k, v in resp.headers.items()},
        "text": text,
        "content_type": resp.headers.get("content-type", ""),
        "elapsed_ms": round((time.monotonic() - started) * 1000),
    }


# ── Security headers ─────────────────────────────────────────────────


_REQUIRED_HEADERS = (
    "strict-transport-security",
    "content-security-policy",
    "x-content-type-options",
    "x-frame-options",
    "referrer-policy",
    "permissions-policy",
    "cross-origin-opener-policy",
)

_DISCLOSURE_HEADERS = ("server", "x-powered-by", "x-aspnet-version", "x-runtime")


@tool
async def web_headers_audit(url: str) -> str:
    """Audit security and disclosure headers on one URL.

    Args:
        url: Target URL (scheme optional).
    """
    target = _absolute(url)
    async with httpx.AsyncClient(headers={"User-Agent": _UA}, verify=True) as client:
        result = await _request(client, "GET", target)
    if "error" in result:
        return _json(result)

    headers = result["headers"]
    present = {h: headers.get(h) for h in _REQUIRED_HEADERS if headers.get(h)}
    missing = [h for h in _REQUIRED_HEADERS if not headers.get(h)]
    disclosure = {h: headers[h] for h in _DISCLOSURE_HEADERS if headers.get(h)}

    # HSTS only matters over HTTPS.
    if urlsplit(target).scheme != "https" and "strict-transport-security" in present:
        present.pop("strict-transport-security")

    score = round(len(present) / len(_REQUIRED_HEADERS) * 100)
    grade = (
        "A"
        if score >= 85
        else "B"
        if score >= 70
        else "C"
        if score >= 50
        else "D"
        if score >= 25
        else "F"
    )
    return _json(
        {
            "url": result["url"],
            "status": result["status"],
            "grade": grade,
            "score": score,
            "present": present,
            "missing": missing,
            "disclosure": disclosure,
        }
    )


# ── CORS ─────────────────────────────────────────────────────────────


@tool
async def web_cors_probe(url: str, evil_origin: str = "https://evil.example") -> str:
    """Probe CORS policy with a hostile Origin and a null Origin.

    Args:
        url: Target URL.
        evil_origin: Attacker-controlled origin to reflect.
    """
    target = _absolute(url)
    findings: dict[str, Any] = {}
    async with httpx.AsyncClient(headers={"User-Agent": _UA}, verify=True) as client:
        for label, origin in (("hostile", evil_origin), ("null", "null")):
            result = await _request(
                client,
                "GET",
                target,
                headers={"Origin": origin, "Access-Control-Request-Method": "GET"},
            )
            if "error" in result:
                findings[label] = result
                continue
            headers = result["headers"]
            acao = headers.get("access-control-allow-origin", "")
            acac = headers.get("access-control-allow-credentials", "").lower()
            verdict = "no_cors"
            if acao == origin and acac == "true":
                verdict = "credentialed_origin_reflection"
            elif acao == origin:
                verdict = "origin_reflection"
            elif acao == "*" and acac == "true":
                verdict = "wildcard_with_credentials"
            elif acao == "*":
                verdict = "wildcard"
            elif acao:
                verdict = "restricted"
            findings[label] = {
                "origin_sent": origin,
                "status": result["status"],
                "access_control_allow_origin": acao,
                "access_control_allow_credentials": acac,
                "access_control_allow_headers": headers.get("access-control-allow-headers", ""),
                "vary": headers.get("vary", ""),
                "verdict": verdict,
            }
    return _json({"url": target, "probes": findings})


# ── HTTP methods ────────────────────────────────────────────────────


@tool
async def web_methods_probe(url: str) -> str:
    """Check advertised methods and TRACE reflection.

    OPTIONS is used to read ``Allow``; TRACE is sent once to check for
    request reflection; a bogus verb checks for method confusion. No
    state-changing verb (PUT/DELETE/PATCH) is sent.

    Args:
        url: Target URL.
    """
    target = _absolute(url)
    out: dict[str, Any] = {}
    async with httpx.AsyncClient(headers={"User-Agent": _UA}, verify=True) as client:
        options = await _request(client, "OPTIONS", target)
        if "error" in options:
            out["options"] = options
        else:
            out["options"] = {
                "status": options["status"],
                "allow": options["headers"].get("allow", ""),
                "access_control_allow_methods": options["headers"].get(
                    "access-control-allow-methods", ""
                ),
            }
        trace = await _request(client, "TRACE", target)
        if "error" in trace:
            out["trace"] = trace
        else:
            reflected = "TRACE" in trace["text"].upper()
            out["trace"] = {
                "status": trace["status"],
                "reflected": reflected,
                "verdict": "trace_enabled_reflection" if reflected else "trace_not_reflected",
            }
        bogus = await _request(client, "FOO", target)
        out["bogus_verb"] = (
            bogus
            if "error" in bogus
            else {"status": bogus["status"], "treated_as_valid": bogus["status"] < 400}
        )
    return _json({"url": target, "methods": out})


# ── Sensitive paths ────────────────────────────────────────────────

# path -> (label, marker regex or None, info_only)
_DEFAULT_PATHS: dict[str, tuple[str, str | None, bool]] = {
    "/.git/HEAD": ("git repository metadata", r"refs/heads|ref:\s", False),
    "/.git/config": ("git config", r"\[core\]|\[remote", False),
    "/.env": ("dotenv secrets", r"(?m)^[A-Z0-9_]{2,}=", False),
    "/.svn/entries": ("subversion metadata", r"\d+|dir", False),
    "/.DS_Store": ("macOS metadata", None, True),
    "/.aws/credentials": ("AWS credentials", r"aws_access_key_id", False),
    "/backup.zip": ("backup archive", None, False),
    "/backup.sql": ("database dump", r"(?i)CREATE TABLE|INSERT INTO|-- MySQL", False),
    "/robots.txt": ("robots", None, True),
    "/sitemap.xml": ("sitemap", r"(?i)<urlset|<sitemapindex", True),
    "/.well-known/security.txt": ("security.txt", None, True),
    "/swagger.json": ("Swagger spec", r'"swagger"|"openapi"', True),
    "/openapi.json": ("OpenAPI spec", r'"openapi"|"swagger"', True),
    "/swagger-ui.html": ("Swagger UI", r"(?i)swagger", True),
    "/v3/api-docs": ("Spring API docs", r'"openapi"|"swagger"', True),
    "/graphql": ("GraphQL endpoint", r"(?i)graphql|query", True),
    "/server-status": ("Apache server-status", r"(?i)Apache Server Status", False),
}


async def _probe_path(
    client: httpx.AsyncClient,
    base: str,
    path: str,
    label: str,
    marker: str | None,
    info_only: bool,
) -> dict[str, Any]:
    result = await _request(client, "GET", base + path)
    if "error" in result:
        return {"path": path, "label": label, "error": result["error"]}
    status = result["status"]
    text = result["text"]
    matched = bool(re.search(marker, text)) if marker else None

    if status in (401, 403, 407):
        verdict = "protected"
    elif status == 200 and (marker is None or matched):
        verdict = "exposed" if not info_only else "present"
    elif status == 200:
        verdict = "present_unverified"
    elif status in (301, 302, 307, 308):
        verdict = "redirect"
    else:
        verdict = "absent"

    return {
        "path": path,
        "label": label,
        "status": status,
        "content_type": result["content_type"],
        "length": len(text),
        "marker_matched": matched,
        "verdict": verdict,
        "location": result["headers"].get("location", ""),
    }


@tool
async def web_sensitive_paths(url: str, paths: str = "") -> str:
    """Probe common exposure paths (VCS, dotenv, backups, docs, status).

    Only a 200 response with a content marker counts as *exposed*;
    401/403 is reported as *protected*.

    Args:
        url: Base URL (origin is used).
        paths: Optional comma-separated extra paths to probe.
    """
    base = _origin(_absolute(url))
    targets = dict(_DEFAULT_PATHS)
    for raw in (p.strip() for p in paths.split(",")):
        if raw:
            targets[raw if raw.startswith("/") else "/" + raw] = ("custom path", None, True)

    semaphore = asyncio.Semaphore(8)
    async with httpx.AsyncClient(headers={"User-Agent": _UA}, verify=True) as client:

        async def limited(path: str, spec: tuple[str, str | None, bool]) -> dict[str, Any]:
            async with semaphore:
                return await _probe_path(client, base, path, *spec)

        results = await asyncio.gather(*(limited(path, spec) for path, spec in targets.items()))

    exposed = [r for r in results if r.get("verdict") == "exposed"]
    return _json(
        {
            "base": base,
            "probed": len(results),
            "exposed": exposed,
            "results": results,
        }
    )


# ── Host header ────────────────────────────────────────────────────


@tool
async def web_host_header_probe(url: str, attacker_host: str = "evil.example") -> str:
    """Test Host / X-Forwarded-Host handling for reflection and routing.

    Args:
        url: Target URL.
        attacker_host: Host value to inject.
    """
    target = _absolute(url)
    async with httpx.AsyncClient(headers={"User-Agent": _UA}, verify=True) as client:
        baseline = await _request(client, "GET", target)
        if "error" in baseline:
            return _json(baseline)
        probes: dict[str, Any] = {}
        for header in ("Host", "X-Forwarded-Host", "X-Host", "Forwarded"):
            value = f"host={attacker_host}" if header == "Forwarded" else attacker_host
            result = await _request(client, "GET", target, headers={header: value})
            if "error" in result:
                probes[header] = result
                continue
            reflected_body = attacker_host in result["text"]
            reflected_location = attacker_host in result["headers"].get("location", "")
            probes[header] = {
                "status": result["status"],
                "reflected_in_body": reflected_body,
                "reflected_in_location": reflected_location,
                "verdict": "reflection"
                if (reflected_body or reflected_location)
                else "no_reflection",
            }
    return _json({"url": target, "baseline_status": baseline["status"], "probes": probes})


# ── Redirect chain ─────────────────────────────────────────────────


@tool
async def web_redirect_trace(url: str, max_hops: int = 8) -> str:
    """Trace redirect chains for both http:// and https:// variants.

    Args:
        url: Target URL or host.
        max_hops: Maximum redirects followed per scheme.
    """
    parts = urlsplit(_absolute(url))
    host_path = parts.netloc + parts.path + (f"?{parts.query}" if parts.query else "")
    traces: dict[str, Any] = {}
    async with httpx.AsyncClient(headers={"User-Agent": _UA}, verify=True) as client:
        for scheme in ("http", "https"):
            current = f"{scheme}://{host_path}"
            chain: list[dict[str, Any]] = []
            seen: set[str] = set()
            for _ in range(max(1, min(max_hops, 15))):
                if current in seen:
                    chain.append({"url": current, "note": "loop detected"})
                    break
                seen.add(current)
                result = await _request(client, "GET", current, follow_redirects=False)
                if "error" in result:
                    chain.append({"url": current, "error": result["error"]})
                    break
                location = result["headers"].get("location", "")
                chain.append(
                    {
                        "url": current,
                        "status": result["status"],
                        "location": location,
                    }
                )
                if result["status"] in (301, 302, 303, 307, 308) and location:
                    current = urljoin(current, location)
                    continue
                break
            traces[scheme] = chain
    return _json({"traces": traces})


# ── Favicon fingerprint ───────────────────────────────────────────


def _mmh3_32(data: bytes, seed: int = 0) -> int:
    """MurmurHash3 x86 32-bit, matching Shodan's favicon hash."""
    c1, c2 = 0xCC9E2D51, 0x1B873593
    h1 = seed
    length = len(data)
    rounded = length & ~3

    for i in range(0, rounded, 4):
        k1 = int.from_bytes(data[i : i + 4], "little")
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1
        h1 = ((h1 << 13) | (h1 >> 19)) & 0xFFFFFFFF
        h1 = (h1 * 5 + 0xE6546B64) & 0xFFFFFFFF

    k1 = 0
    tail = data[rounded:]
    if len(tail) >= 3:
        k1 ^= tail[2] << 16
    if len(tail) >= 2:
        k1 ^= tail[1] << 8
    if tail:
        k1 ^= tail[0]
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1

    h1 ^= length
    h1 ^= h1 >> 16
    h1 = (h1 * 0x85EBCA6B) & 0xFFFFFFFF
    h1 ^= h1 >> 13
    h1 = (h1 * 0xC2B2AE35) & 0xFFFFFFFF
    h1 ^= h1 >> 16
    return h1 if h1 < 2**31 else h1 - 2**32


def _shodan_favicon_hash(raw: bytes) -> int:
    encoded = base64.encodebytes(raw)
    return _mmh3_32(encoded)


@tool
async def web_favicon_hash(url: str) -> str:
    """Fetch /favicon.ico and compute Shodan-compatible and crypto hashes.

    Args:
        url: Base URL or any URL on the target.
    """
    base = _origin(_absolute(url))
    async with httpx.AsyncClient(headers={"User-Agent": _UA}, verify=True) as client:
        try:
            resp = await client.get(base + "/favicon.ico", timeout=_TIMEOUT)
        except httpx.HTTPError as exc:
            return _json({"url": base, "error": f"{type(exc).__name__}: {exc}"})
    raw = resp.content
    if resp.status_code != 200 or not raw:
        return _json(
            {
                "url": base + "/favicon.ico",
                "status": resp.status_code,
                "error": "no favicon body",
            }
        )
    return _json(
        {
            "url": base + "/favicon.ico",
            "status": resp.status_code,
            "bytes": len(raw),
            "shodan_favicon_hash": _shodan_favicon_hash(raw),
            "md5": hashlib.md5(raw).hexdigest(),
            "sha256": hashlib.sha256(raw).hexdigest(),
            "content_type": resp.headers.get("content-type", ""),
        }
    )


# ── Endpoint checklist ────────────────────────────────────────────


@tool
def endpoint_checklist(url: str, technology: str = "", profile: str = "") -> str:
    """Return a tailored security checklist for an endpoint.

    Profiles: REST_API, AUTHENTICATION, FILE_UPLOAD, GRAPHQL, ADMIN.
    Auto-detected from the URL/technology when not supplied.

    Args:
        url: Endpoint URL or path.
        technology: Observed stack (graphql, php, spring, ...).
        profile: Force a profile instead of auto-detection.
    """
    try:
        return _json(build_checklist(url, technology, profile))
    except ValueError as exc:
        return _json({"error": str(exc)})


WEB_PROBE_TOOLS = [
    web_headers_audit,
    web_cors_probe,
    web_methods_probe,
    web_sensitive_paths,
    web_host_header_probe,
    web_redirect_trace,
    web_favicon_hash,
    endpoint_checklist,
]
