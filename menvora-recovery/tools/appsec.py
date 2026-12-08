"""appsec_* tools, recovered from the lost Decepticon MCP.

  appsec_discover(url)                 crawl route, form, script, sitemap
  appsec_session(url, email, password)  login, simpan cookie
  appsec_scan(url, cookie_file)         permukaan setelah sesi
"""
from __future__ import annotations

import http.cookiejar
import json
import re
import ssl
import urllib.parse
import urllib.request

UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36"
CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE


def _opener(cookie_file: str = "") -> urllib.request.OpenerDirector:
    jar = http.cookiejar.MozillaCookieJar(cookie_file) if cookie_file else http.cookiejar.CookieJar()
    if cookie_file:
        try:
            jar.load(ignore_discard=True)
        except OSError:
            pass
    return urllib.request.build_opener(
        urllib.request.HTTPCookieProcessor(jar),
        urllib.request.HTTPSHandler(context=CTX),
    )


def _get(op, url: str, data: bytes | None = None, timeout: int = 20) -> dict:
    req = urllib.request.Request(url, data=data, headers={"User-Agent": UA})
    try:
        with op.open(req, timeout=timeout) as r:
            body = r.read(300000)
            return {"url": r.geturl(), "status": r.status, "body": body.decode("utf-8", "replace")}
    except urllib.error.HTTPError as e:
        return {"url": url, "status": e.code, "body": e.read(20000).decode("utf-8", "replace")}
    except Exception as e:  # noqa: BLE001
        return {"url": url, "status": 0, "error": type(e).__name__}


def discover(url: str) -> dict:
    root = "{0.scheme}://{0.netloc}".format(urllib.parse.urlparse(url))
    op = _opener()
    page = _get(op, url)
    body = page.get("body", "")
    links = sorted(set(re.findall(r'href="([^"#]+)"', body)))
    forms = []
    for action, inner in re.findall(r'<form[^>]*action="([^"]*)"[^>]*>(.*?)</form>', body, re.S | re.I):
        fields = re.findall(r'name="([^"]+)"', inner)
        method = "post" if re.search(r'method="post"', inner, re.I) else "get"
        forms.append({"action": urllib.parse.urljoin(root, action or url), "method": method, "fields": fields})
    scripts = sorted(set(re.findall(r'src="([^"]+\.js[^"]*)"', body)))
    robots = _get(op, root + "/robots.txt")
    sitemap = _get(op, root + "/sitemap.xml")
    return {
        "url": url, "status": page.get("status"),
        "links": [l for l in links if l.startswith(("http", "/"))][:80],
        "forms": forms, "scripts": scripts[:40],
        "robots": robots.get("body", "")[:2000],
        "sitemap_urls": sorted(set(re.findall(r"<loc>([^<]+)", sitemap.get("body", ""))))[:100],
    }


def session(url: str, email: str, password: str, cookie_file: str = "/tmp/appsec-cookies.txt") -> dict:
    op = _opener(cookie_file)
    page = _get(op, url)
    body = page.get("body", "")
    token = ""
    m = re.search(r'name="_token" value="([^"]+)"', body)
    if m:
        token = m.group(1)
    fields = {"email": email, "password": password}
    if token:
        fields["_token"] = token
    data = urllib.parse.urlencode(fields).encode()
    res = _get(op, url, data=data)
    cookies = [{"name": c.name, "domain": c.domain} for c in op.handlers[0].cookiejar] if op.handlers else []
    return {"login_status": res.get("status"), "final_url": res.get("url"),
            "token_found": bool(token), "cookies": cookies, "cookie_file": cookie_file}


def scan(url: str, cookie_file: str = "") -> dict:
    op = _opener(cookie_file) if cookie_file else _opener()
    disc = discover(url)
    findings = []
    for path in ("/.env", "/.git/HEAD", "/storage/logs/laravel.log", "/telescope",
                 "/_ignition/health-check", "/server-status", "/composer.json"):
        r = _get(op, url.rstrip("/") + path)
        if r.get("status") not in (404, 0):
            findings.append({"path": path, "status": r.get("status"), "len": len(r.get("body", ""))})
    for form in disc["forms"]:
        findings.append({"form": form["action"], "method": form["method"], "fields": form["fields"]})
    return {"url": url, "discover": {k: disc[k] for k in ("status", "forms", "scripts")},
            "findings": findings}
