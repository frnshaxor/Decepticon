"""Keyless passive-intelligence sources.

Wrappers around public, no-API-key sources used during recon:
certificate transparency (crt.sh, Cert Spotter), passive DNS
(RapidDNS, HackerTarget, AnubisDB, AlienVault OTX), URL archives
(Common Crawl, Wayback CDX, urlscan.io) and host intel (Shodan
InternetDB, BGPView, Team Cymru via DNS-over-HTTPS).

All sources are best-effort: one failing source never fails the call,
it is reported per-source with its error. Results are normalized and
deduplicated. No network request is made to the target itself by the
passive tools; ``host_intel`` only resolves DNS and queries third-party
APIs.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import re
import socket
from typing import Any
from urllib.parse import quote

import httpx
from langchain_core.tools import tool

_DEFAULT_TIMEOUT = 25.0
_MAX_BODY = 4_000_000
_UA = "Mozilla/5.0 (X11; Linux x86_64) recon-intel/1.0"

_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$"
)
_HOSTNAME_RE = re.compile(r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}\b")


def _json(data: Any) -> str:
    return json.dumps(data, indent=2, default=str, ensure_ascii=False)


def _clean_domain(domain: str) -> str:
    value = (domain or "").strip().lower()
    if "://" in value:
        value = value.split("://", 1)[1]
    value = value.split("/", 1)[0].split(":", 1)[0].strip(".")
    if not _DOMAIN_RE.match(value):
        raise ValueError(f"invalid domain: {domain!r}")
    return value


def _normalize_host(host: str, domain: str) -> str | None:
    value = (host or "").strip().lower().lstrip("*.").rstrip(".")
    if not value or len(value) > 253:
        return None
    if value != domain and not value.endswith("." + domain):
        return None
    if not _HOSTNAME_RE.fullmatch(value):
        return None
    return value


async def _get(
    client: httpx.AsyncClient,
    url: str,
    *,
    timeout: float = _DEFAULT_TIMEOUT,
    headers: dict[str, str] | None = None,
) -> httpx.Response:
    response = await client.get(url, timeout=timeout, headers=headers)
    response.raise_for_status()
    if len(response.content) > _MAX_BODY:
        raise ValueError(f"response too large ({len(response.content)} bytes)")
    return response


# ── Subdomain sources ──────────────────────────────────────────────────


async def _subdomains_crtsh(client: httpx.AsyncClient, domain: str) -> list[str]:
    resp = await _get(client, f"https://crt.sh/?q=%25.{quote(domain)}&output=json")
    data = resp.json()
    hosts: list[str] = []
    for row in data if isinstance(data, list) else []:
        for name in str(row.get("name_value", "")).splitlines():
            hosts.append(name)
    return hosts


async def _subdomains_certspotter(client: httpx.AsyncClient, domain: str) -> list[str]:
    url = (
        "https://api.certspotter.com/v1/issuances"
        f"?domain={quote(domain)}&include_subdomains=true&expand=dns_names"
    )
    resp = await _get(client, url)
    hosts: list[str] = []
    for row in resp.json() if isinstance(resp.json(), list) else []:
        hosts.extend(row.get("dns_names", []))
    return hosts


async def _subdomains_rapiddns(client: httpx.AsyncClient, domain: str) -> list[str]:
    resp = await _get(client, f"https://rapiddns.io/subdomain/{quote(domain)}?full=1")
    return _HOSTNAME_RE.findall(resp.text)


async def _subdomains_hackertarget(client: httpx.AsyncClient, domain: str) -> list[str]:
    resp = await _get(client, f"https://api.hackertarget.com/hostsearch/?q={quote(domain)}")
    hosts: list[str] = []
    for line in resp.text.splitlines():
        if "," in line:
            hosts.append(line.split(",", 1)[0])
    return hosts


async def _subdomains_anubis(client: httpx.AsyncClient, domain: str) -> list[str]:
    resp = await _get(client, f"https://jldc.me/anubis/subdomains/{quote(domain)}")
    data = resp.json()
    return [str(h) for h in data] if isinstance(data, list) else []


async def _subdomains_otx(client: httpx.AsyncClient, domain: str) -> list[str]:
    url = f"https://otx.alienvault.com/api/v1/indicators/domain/{quote(domain)}/passive_dns"
    resp = await _get(client, url)
    data = resp.json()
    rows = data.get("passive_dns", []) if isinstance(data, dict) else []
    return [str(r.get("hostname", "")) for r in rows if r.get("hostname")]


_SUBDOMAIN_SOURCES = {
    "crtsh": _subdomains_crtsh,
    "certspotter": _subdomains_certspotter,
    "rapiddns": _subdomains_rapiddns,
    "hackertarget": _subdomains_hackertarget,
    "anubis": _subdomains_anubis,
    "otx": _subdomains_otx,
}


# ── URL archive sources ────────────────────────────────────────────────


async def _urls_wayback(client: httpx.AsyncClient, domain: str, limit: int) -> list[str]:
    url = (
        "https://web.archive.org/cdx/search/cdx"
        f"?url=*.{quote(domain)}&output=json&fl=original&collapse=urlkey&limit={limit}"
    )
    resp = await _get(client, url, timeout=40)
    data = resp.json()
    if not isinstance(data, list) or len(data) <= 1:
        return []
    return [str(row[0]) for row in data[1:] if row]


async def _urls_commoncrawl(client: httpx.AsyncClient, domain: str, limit: int) -> list[str]:
    coll = await _get(client, "https://index.commoncrawl.org/collinfo.json")
    indexes = coll.json()
    if not isinstance(indexes, list) or not indexes:
        return []
    index_id = str(indexes[0].get("id", ""))
    if not index_id:
        return []
    url = (
        f"https://index.commoncrawl.org/{index_id}-index"
        f"?url=*.{quote(domain)}/*&output=json&fl=url&collapse=urlkey&limit={limit}"
    )
    resp = await _get(client, url, timeout=60)
    urls: list[str] = []
    for line in resp.text.splitlines():
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(row, dict) and row.get("url"):
            urls.append(str(row["url"]))
    return urls


async def _urls_urlscan(client: httpx.AsyncClient, domain: str, limit: int) -> list[str]:
    url = f"https://urlscan.io/api/v1/search/?q=domain:{quote(domain)}&size={min(limit, 100)}"
    resp = await _get(client, url, timeout=40)
    data = resp.json()
    urls: list[str] = []
    for row in data.get("results", []) if isinstance(data, dict) else []:
        page = row.get("page") or {}
        if page.get("url"):
            urls.append(str(page["url"]))
    return urls


_URL_SOURCES = {
    "wayback": _urls_wayback,
    "commoncrawl": _urls_commoncrawl,
    "urlscan": _urls_urlscan,
}


# ── Host intel ────────────────────────────────────────────────────────


async def _resolve(host: str) -> list[str]:
    try:
        infos = await asyncio.to_thread(
            socket.getaddrinfo, host, None, socket.AF_UNSPEC, socket.SOCK_STREAM
        )
    except OSError:
        return []
    addresses: list[str] = []
    for info in infos:
        addr = str(info[4][0])
        if addr not in addresses:
            addresses.append(addr)
    return addresses


async def _internetdb(client: httpx.AsyncClient, ip: str) -> dict[str, Any]:
    resp = await _get(client, f"https://internetdb.shodan.io/{quote(ip)}", timeout=15)
    data = resp.json()
    if not isinstance(data, dict):
        return {"error": "unexpected response shape"}
    return {
        "ports": data.get("ports", []),
        "hostnames": data.get("hostnames", []),
        "cpes": data.get("cpes", []),
        "tags": data.get("tags", []),
        "vulns": sorted((data.get("vulns") or {}).keys()),
    }


async def _bgpview(client: httpx.AsyncClient, host: str, ip: str) -> dict[str, Any]:
    if ip:
        resp = await _get(client, f"https://api.bgpview.io/ip/{quote(ip)}", timeout=15)
        data = resp.json()
        prefixes = (data.get("data") or {}).get("prefixes", []) if isinstance(data, dict) else []
        return {
            "prefixes": [
                {
                    "prefix": p.get("prefix"),
                    "asn": (p.get("asn") or {}).get("asn"),
                    "name": (p.get("asn") or {}).get("name"),
                    "description": (p.get("asn") or {}).get("description"),
                }
                for p in prefixes
            ]
        }
    resp = await _get(client, f"https://api.bgpview.io/search?query_term={quote(host)}", timeout=15)
    data = resp.json()
    prefixes = (data.get("data") or {}).get("ipv4_prefixes", []) if isinstance(data, dict) else []
    return {
        "prefixes": [
            {
                "prefix": p.get("prefix"),
                "asn": (p.get("asn") or {}).get("asn"),
                "name": (p.get("asn") or {}).get("name"),
            }
            for p in prefixes[:20]
        ]
    }


async def _cymru(client: httpx.AsyncClient, ip: str) -> dict[str, Any]:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return {"error": f"not an IP: {ip}"}
    if addr.version != 4:
        return {"note": "Team Cymru lookup implemented for IPv4 only"}
    query = ".".join(reversed(ip.split("."))) + ".origin.asn.cymru.com"
    resp = await _get(client, f"https://dns.google/resolve?name={query}&type=TXT", timeout=15)
    data = resp.json()
    answers = data.get("Answer", []) if isinstance(data, dict) else []
    records = [str(a.get("data", "")).strip('"') for a in answers if a.get("data")]
    return {"records": records}


# ── Tools ────────────────────────────────────────────────────────────


def _selected(requested: str, available: dict[str, Any]) -> list[str]:
    wanted = [s.strip().lower() for s in requested.split(",") if s.strip()]
    if not wanted:
        return list(available)
    unknown = [s for s in wanted if s not in available]
    if unknown:
        raise ValueError(f"unknown source(s): {unknown}; available: {sorted(available)}")
    return wanted


@tool
async def passive_subdomains(domain: str, sources: str = "") -> str:
    """Enumerate subdomains from keyless passive sources.

    WHEN TO USE: At the start of recon, before any active probing.
    Sources: crtsh, certspotter, rapiddns, hackertarget, anubis, otx
    (default: all). Each source is independent; failures are reported,
    not raised.

    Args:
        domain: Root domain, e.g. example.com.
        sources: Optional comma-separated subset of source names.
    """
    try:
        domain = _clean_domain(domain)
        names = _selected(sources, _SUBDOMAIN_SOURCES)
    except ValueError as exc:
        return _json({"error": str(exc)})

    per_source: dict[str, Any] = {}
    found: set[str] = set()
    async with httpx.AsyncClient(headers={"User-Agent": _UA}, follow_redirects=True) as client:
        results = await asyncio.gather(
            *(_SUBDOMAIN_SOURCES[name](client, domain) for name in names),
            return_exceptions=True,
        )
    for name, result in zip(names, results, strict=True):
        if isinstance(result, BaseException):
            per_source[name] = {"error": f"{type(result).__name__}: {result}"}
            continue
        clean = {h for h in (_normalize_host(x, domain) for x in result) if h}
        found |= clean
        per_source[name] = {"count": len(clean)}

    return _json(
        {
            "domain": domain,
            "total_unique": len(found),
            "subdomains": sorted(found),
            "sources": per_source,
        }
    )


@tool
async def passive_urls(domain: str, limit: int = 200, sources: str = "") -> str:
    """Collect archived URLs for a domain from keyless archives.

    WHEN TO USE: To expand the endpoint surface before crawling.
    Sources: wayback, commoncrawl, urlscan (default: all).

    Args:
        domain: Root domain.
        limit: Per-source URL cap (default 200).
        sources: Optional comma-separated subset of source names.
    """
    try:
        domain = _clean_domain(domain)
        names = _selected(sources, _URL_SOURCES)
    except ValueError as exc:
        return _json({"error": str(exc)})

    cap = max(1, min(int(limit), 2000))
    per_source: dict[str, Any] = {}
    urls: set[str] = set()
    async with httpx.AsyncClient(headers={"User-Agent": _UA}, follow_redirects=True) as client:
        results = await asyncio.gather(
            *(_URL_SOURCES[name](client, domain, cap) for name in names),
            return_exceptions=True,
        )
    for name, result in zip(names, results, strict=True):
        if isinstance(result, BaseException):
            per_source[name] = {"error": f"{type(result).__name__}: {result}"}
            continue
        clean = {u for u in result if u.startswith(("http://", "https://"))}
        urls |= clean
        per_source[name] = {"count": len(clean)}

    return _json(
        {
            "domain": domain,
            "total_unique": len(urls),
            "urls": sorted(urls)[:cap],
            "truncated": len(urls) > cap,
            "sources": per_source,
        }
    )


@tool
async def host_intel(host: str) -> str:
    """Resolve a host and enrich its IPs with keyless host intelligence.

    Combines DNS resolution, Shodan InternetDB (ports, hostnames, CVEs),
    BGPView (ASN/prefix) and Team Cymru origin-AS via DNS-over-HTTPS.

    Args:
        host: Domain or IP address.
    """
    host = (host or "").strip().lower()
    if not host:
        return _json({"error": "host is empty"})

    try:
        ipaddress.ip_address(host)
        addresses = [host]
    except ValueError:
        addresses = await _resolve(host)

    if not addresses:
        return _json({"host": host, "error": "could not resolve host", "addresses": []})

    results: dict[str, Any] = {}
    async with httpx.AsyncClient(headers={"User-Agent": _UA}, follow_redirects=True) as client:
        for ip in addresses[:5]:
            gathered = await asyncio.gather(
                _internetdb(client, ip),
                _bgpview(client, host, ip),
                _cymru(client, ip),
                return_exceptions=True,
            )
            entry: dict[str, Any] = {"ip": ip}
            for label, value in zip(("internetdb", "bgp", "cymru"), gathered, strict=True):
                if isinstance(value, BaseException):
                    entry[label] = {"error": f"{type(value).__name__}: {value}"}
                else:
                    entry[label] = value
            results[ip] = entry

    return _json({"host": host, "addresses": addresses, "intel": results})


PASSIVE_INTEL_TOOLS = [passive_subdomains, passive_urls, host_intel]
