"""recon_deep: recon mendalam untuk satu host (bukan subdomain enumeration).

Metodologi diambil dari pipeline reconFTW (six2dez) untuk bagian web:
tech/header/cookie fingerprint -> URL extraction (crawl + JS) -> parameter
inventory -> endpoint/secret mining -> CVE matching.

Dipakai untuk menjawab pertanyaan "CVE mana yang berlaku untuk host ini",
bukan untuk mencari subdomain (scope kita hanya dua host).

    python menvora_tools.py recon_deep https://app.menvorainterasia.com
    python menvora_tools.py recon_deep https://host --depth 3 --max-urls 400

Output: recon/<host>/summary.json, urls.txt, params.json, js_findings.json, REPORT.md
"""
from __future__ import annotations

import json
import re
import ssl
import time
import urllib.parse
import urllib.request
from collections import deque
from pathlib import Path

OUT = Path(__file__).parent.parent / "recon"
UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120 Safari/537.36"
CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE

SKIP_EXT = (".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico", ".woff", ".woff2",
            ".ttf", ".eot", ".mp4", ".mp3", ".pdf", ".zip", ".ico")
SECRET_PATTERNS = {
    "aws_key": r"AKIA[0-9A-Z]{16}",
    "google_api": r"AIza[0-9A-Za-z\-_]{35}",
    "stripe": r"(?:sk|pk)_(?:live|test)_[0-9a-zA-Z]{16,}",
    "github_token": r"gh[pousr]_[A-Za-z0-9]{36,}",
    "slack": r"xox[baprs]-[0-9A-Za-z-]{10,}",
    "jwt": r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{6,}",
    "private_key": r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----",
    "laravel_key": r"APP_KEY\s*[=:]\s*[\"']?base64:[A-Za-z0-9+/=]{20,}",
    "basic_auth": r"Authorization:\s*Basic\s+[A-Za-z0-9+/=]{8,}",
}
INTERESTING_PATHS = [
    "/.env", "/.env.bak", "/.env.example", "/.git/config", "/.git/HEAD", "/.svn/entries",
    "/composer.json", "/composer.lock", "/package.json", "/yarn.lock",
    "/storage/logs/laravel.log", "/storage/framework/sessions", "/bootstrap/cache/config.php",
    "/telescope", "/_ignition/health-check", "/horizon", "/phpinfo.php", "/info.php",
    "/server-status", "/actuator", "/actuator/env", "/swagger.json", "/openapi.json",
    "/api", "/api/v1", "/graphql", "/.well-known/security.txt", "/robots.txt", "/sitemap.xml",
    "/backup.zip", "/backup.sql", "/db.sql", "/debug", "/console", "/admin", "/login",
]


def fetch(url: str, timeout: int = 15) -> dict:
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "*/*"})
    t0 = time.time()
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=CTX) as r:
            body = r.read(400000).decode("utf-8", "replace")
            return {"url": r.geturl(), "status": r.status, "len": len(body), "body": body,
                    "headers": {k.lower(): v for k, v in r.headers.items()},
                    "ms": int((time.time() - t0) * 1000)}
    except urllib.error.HTTPError as e:
        body = e.read(200000).decode("utf-8", "replace") if e.fp else ""
        return {"url": url, "status": e.code, "len": len(body), "body": body,
                "headers": {k.lower(): v for k, v in (e.headers or {}).items()},
                "ms": int((time.time() - t0) * 1000)}
    except Exception as exc:  # noqa: BLE001
        return {"url": url, "status": 0, "len": 0, "body": "", "headers": {},
                "error": type(exc).__name__, "ms": int((time.time() - t0) * 1000)}


def tech(resp: dict) -> dict:
    h, b = resp["headers"], resp["body"].lower()
    out = {"server": h.get("server", ""), "php": h.get("x-powered-by", "")}
    if "laravel" in b or "laravel_session" in str(h) or "xsrf-token" in h.get("set-cookie", "").lower():
        out["framework"] = "laravel"
    m = re.search(r"laravel\s*([0-9]+\.[0-9]+(?:\.[0-9]+)?)", resp["body"], re.I)
    if m:
        out["laravel_version"] = m.group(1)
    cookies = h.get("set-cookie", "")
    out["cookies"] = [c.split("=")[0].strip() for c in cookies.split(",") if "=" in c]
    for key in ("x-frame-options", "content-security-policy", "strict-transport-security",
                "x-content-type-options", "referrer-policy"):
        if key in h:
            out[key] = h[key][:120]
    if "cloudflare" in h.get("server", "").lower() or "cf-ray" in h:
        out["waf"] = "cloudflare"
    return out


def crawl(base: str, depth: int, max_urls: int, budget_s: int = 90) -> dict:
    host = urllib.parse.urlparse(base).netloc
    seen, queue, urls, pages = set(), deque([(base, 0)]), [], {}
    deadline = time.time() + budget_s
    while queue and len(urls) < max_urls and time.time() < deadline:
        url, d = queue.popleft()
        if url in seen:
            continue
        seen.add(url)
        path = urllib.parse.urlparse(url).path.lower()
        if path.endswith(SKIP_EXT):
            continue
        r = fetch(url, timeout=8)
        if not r.get("status"):
            continue
        urls.append({"url": url, "status": r["status"], "len": r["len"]})
        if "html" not in r["headers"].get("content-type", "text/html"):
            continue
        pages[url] = {"status": r["status"], "len": r["len"], "body": r["body"][:60000]}
        if d >= depth:
            continue
        for href in re.findall(r'(?:href|src|action)="([^"#?]+)', r["body"]):
            nxt = urllib.parse.urljoin(url, href)
            p = urllib.parse.urlparse(nxt)
            if p.netloc == host and nxt not in seen and not p.path.lower().endswith(SKIP_EXT):
                queue.append((nxt, d + 1))
    return {"urls": urls, "pages": pages}


def js_findings(pages: dict) -> dict:
    hosts = urllib.parse.urlparse(next(iter(pages))).netloc if pages else ""
    endpoints, files, secrets = set(), set(), []
    for url, page in pages.items():
        body = page["body"]
        for src in re.findall(r'src="([^"]+\.js[^"]*)"', body):
            full = urllib.parse.urljoin(url, src)
            files.add(full)
            r = fetch(full)
            if r.get("status") == 200:
                for ep in re.findall(r'["\'](/[a-zA-Z0-9_\-/]{3,80})["\']', r["body"]):
                    endpoints.add(ep)
                for name, pat in SECRET_PATTERNS.items():
                    for m in re.findall(pat, r["body"])[:3]:
                        secrets.append({"type": name, "file": full, "match": m[:80]})
        for name, pat in SECRET_PATTERNS.items():
            for m in re.findall(pat, body)[:3]:
                secrets.append({"type": name, "page": url, "match": m[:80]})
    return {"js_files": sorted(files), "endpoints": sorted(endpoints)[:500], "secrets": secrets}


def params(urls: list[dict], pages: dict) -> dict:
    inv: dict[str, set] = {}
    for u in urls:
        q = urllib.parse.parse_qs(urllib.parse.urlparse(u["url"]).query)
        for k, v in q.items():
            inv.setdefault(k, set()).add("query")
    for url, page in pages.items():
        for name in re.findall(r'name="([^"]+)"', page["body"]):
            inv.setdefault(name, set()).add("form")
    return {k: sorted(v) for k, v in inv.items() if not k.startswith(("__", "_token"))}


def version_hunt(base: str, tech_info: dict) -> dict:
    """Cari versi framework/runtime dari halaman error/debug yang terbuka."""
    found = {}
    for path in ("/password", "/404", "/api/404", "/nonexistent-debug"):
        r = fetch(base.rstrip("/") + path, timeout=15)
        if r.get("status") in (405, 500) and r.get("len", 0) > 10000:
            m = re.search(r"Laravel\s*([0-9]+\.[0-9]+\.[0-9]+)", r["body"])
            if m:
                found["laravel_version"] = m.group(1)
            p = re.search(r"PHP\s*([0-9]+\.[0-9]+\.[0-9]+)", r["body"])
            if p:
                found["php_version"] = p.group(1)
            if found:
                found["source"] = path
                break
    tech_info.update(found)
    return tech_info


def probe_paths(base: str) -> list[dict]:
    out = []
    root = base.rstrip("/")
    for p in INTERESTING_PATHS:
        r = fetch(root + p, timeout=10)
        if r.get("status") in (200, 201, 204, 301, 302, 401, 403) and (
                r["status"] != 404 and r.get("len", 0) > 0):
            out.append({"path": p, "status": r["status"], "len": r["len"],
                        "ct": r["headers"].get("content-type", "")})
    return out


def run(url: str, depth: int = 2, max_urls: int = 200) -> dict:
    host = urllib.parse.urlparse(url).netloc
    home = fetch(url)
    c = crawl(url, depth, max_urls)
    js = js_findings(c["pages"])
    p = params(c["urls"], c["pages"])
    paths = probe_paths(url)
    t = version_hunt(url, tech(home))
    report = {
        "host": host, "url": url, "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "home": {"status": home.get("status"), "len": home.get("len"), "ms": home.get("ms")},
        "tech": t,
        "urls": c["urls"][:500], "param_count": len(p), "params": p,
        "js": js, "interesting": paths,
    }
    d = OUT / host
    d.mkdir(parents=True, exist_ok=True)
    (d / "summary.json").write_text(json.dumps(report, indent=1))
    (d / "urls.txt").write_text("\n".join(u["url"] for u in report["urls"]) + "\n")
    (d / "params.json").write_text(json.dumps(p, indent=1))
    (d / "js_findings.json").write_text(json.dumps(js, indent=1))
    lines = [f"# Recon {host}", "", f"- tech: {json.dumps(report['tech'])}",
             f"- url ditemukan: {len(report['urls'])}", f"- parameter: {report['param_count']}",
             f"- JS file: {len(js['js_files'])}", f"- endpoint dari JS: {len(js['endpoints'])}",
             f"- potensi secret: {len(js['secrets'])}", "", "## Path menarik", "",
             "| path | status | len |", "|---|---:|---:|"]
    lines += [f"| {i['path']} | {i['status']} | {i['len']} |" for i in paths]
    if js["secrets"]:
        lines += ["", "## Kandidat secret", ""] + [
            f"- {s['type']}: `{s['match'][:40]}...` di {s.get('file') or s.get('page')}" for s in js["secrets"]]
    (d / "REPORT.md").write_text("\n".join(lines) + "\n")
    return report


def cve_fit(host: str) -> dict:
    """Cocokkan hasil recon ke indeks CVE lokal -> kandidat yang berlaku."""
    import web_cve
    summary = OUT / host / "summary.json"
    if not summary.exists():
        return {"host": host, "error": "recon belum jalan"}
    tech_info = json.loads(summary.read_text())["tech"]
    products = []
    if tech_info.get("framework") == "laravel":
        products.append(("laravel", tech_info.get("laravel_version", "")))
    if tech_info.get("php_version"):
        products.append(("php", tech_info["php_version"]))
    if "litespeed" in (tech_info.get("server") or "").lower():
        products.append(("litespeedtech", ""))
    result = {"host": host, "products": products, "candidates": []}
    for product, version in products:
        m = web_cve.match(product, version)
        for c in m.get("candidates", []):
            c.update({"matched_product": product, "fingerprint_version": version})
            result["candidates"].append(c)
    result["candidates"].sort(key=lambda c: -c["score"])
    (OUT / host / "cve-fit.json").write_text(json.dumps(result, indent=1))
    return result


if __name__ == "__main__":
    import sys
    rep = run(sys.argv[1])
    print(json.dumps({k: rep[k] for k in ("host", "tech", "param_count", "interesting")}, indent=1)[:2000])
