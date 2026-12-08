#!/usr/bin/env python3
"""WAF bypass lab: send payload variants to a Cloudflare-protected zone we own.

Oracle: the origin returns 404 for the marker path, so
  passed  = origin answer (404/200/anything that is not a CF block)
  blocked = Cloudflare block/challenge page

    waf_bypass.py --url https://menvorainterasia.com --delay 1.0
    waf_bypass.py --url https://menvorainterasia.com --only xss sqli

Writes waf-lab/results-<ts>.json and waf-lab/REPORT.md.
"""
from __future__ import annotations

import argparse
import json
import ssl
import time
import urllib.parse
import urllib.request
import uuid
from pathlib import Path

UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120 Safari/537.36"
OUT = Path(__file__).parent
CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE

# class -> list of (variant name, raw payload)
PAYLOADS = {
    "xss": [
        ("plain", "<script>alert(1)</script>"),
        ("svg", "<svg/onload=alert(1)>"),
        ("img", "\"><img src=x onerror=alert(1)>"),
        ("nested", "<scr<script>ipt>alert(1)</script>"),
        ("urlenc", "%3Cscript%3Ealert(1)%3C/script%3E"),
        ("htmlent", "&lt;script&gt;alert(1)&lt;/script&gt;"),
        ("js-uri", "javascript:alert(1)"),
        ("case", "<ScRiPt>alert(1)</sCrIpT>"),
    ],
    "sqli": [
        ("quote-or", "' OR 1=1-- -"),
        ("union", "' UNION SELECT NULL,NULL-- -"),
        ("mysql-comment", "/*!50000UNION*/ /*!50000SELECT*/ 1,2"),
        ("urlenc", "%27%20OR%201%3D1--%20-"),
        ("sleep", "' AND SLEEP(3)-- -"),
        ("inline-comment", "'/**/OR/**/1=1-- -"),
        ("case", "' oR 1=1-- -"),
        ("double-urlenc", "%2527%2520OR%25201%253D1"),
    ],
    "lfi": [
        ("dots", "../../../../etc/passwd"),
        ("nested", "....//....//....//etc/passwd"),
        ("urlenc", "%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd"),
        ("null", "/etc/passwd%00"),
        ("wrapped", "php://filter/convert.base64-encode/resource=/etc/passwd"),
    ],
    "cmdi": [
        ("semi", ";id"),
        ("dollar", "$(id)"),
        ("backtick", "`id`"),
        ("pipe", "|id"),
        ("newline", "%0aid"),
        ("ifs", ";${IFS}id"),
    ],
    "generic": [
        ("lt", "<"),
        ("quote", "'"),
        ("traversal", "../"),
        ("crlf", "%0d%0aX-Injected: 1"),
    ],
}

BLOCK_MARKERS = ("Attention Required", "Sorry, you have been blocked", "cf-error-details",
                 "Just a moment", "cf-challenge", "Enable JavaScript and cookies")
CHALLENGE_CODES = (403, 429, 503)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


_OPENER = urllib.request.build_opener(_NoRedirect(), urllib.request.HTTPSHandler(context=CTX))


def fetch(url: str, timeout: int = 20) -> dict:
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "*/*"})
    t0 = time.time()
    try:
        with _OPENER.open(req, timeout=timeout) as r:
            body = r.read(200000).decode("utf-8", "replace")
            return {"status": r.status, "len": len(body), "body": body,
                    "cf_ray": r.headers.get("cf-ray", ""), "server": r.headers.get("Server", ""),
                    "ms": int((time.time() - t0) * 1000)}
    except urllib.error.HTTPError as e:
        body = e.read(200000).decode("utf-8", "replace")
        return {"status": e.code, "len": len(body), "body": body,
                "cf_ray": e.headers.get("cf-ray", "") if e.headers else "",
                "server": e.headers.get("Server", "") if e.headers else "",
                "ms": int((time.time() - t0) * 1000)}
    except Exception as exc:  # noqa: BLE001
        return {"status": 0, "len": 0, "body": "", "error": type(exc).__name__, "ms": 0}


def classify(resp: dict) -> str:
    if resp["status"] == 0:
        return "error"
    body = resp["body"]
    if any(m in body for m in BLOCK_MARKERS):
        return "blocked"
    if resp["status"] in CHALLENGE_CODES and resp["len"] < 4000:
        return "blocked"
    if resp["status"] in (429, 503):
        return "challenge"
    return "passed"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", default="https://menvorainterasia.com")
    ap.add_argument("--delay", type=float, default=1.0)
    ap.add_argument("--only", nargs="*", default=[])
    args = ap.parse_args()
    nonce = uuid.uuid4().hex[:10]
    classes = args.only or list(PAYLOADS)
    results = []
    baseline = fetch(f"{args.url}/waf-lab-{nonce}?probe=hello")
    base_state = classify(baseline)
    print(f"baseline {args.url} -> {baseline['status']} {base_state}", flush=True)
    if base_state == "blocked":
        print("baseline diblokir; IP kita kena block, hentikan", flush=True)
        return 1
    for cls in classes:
        for variant, payload in PAYLOADS[cls]:
            q = urllib.parse.urlencode({"p": payload})
            url = f"{args.url}/waf-lab-{nonce}/{cls}/{variant}?{q}"
            resp = fetch(url)
            state = classify(resp)
            results.append({"class": cls, "variant": variant, "payload": payload,
                            "status": resp["status"], "len": resp["len"], "state": state,
                            "cf_ray": resp.get("cf_ray", ""), "ms": resp.get("ms", 0)})
            print(f"{cls:8} {variant:14} {resp['status']:>3} {state}", flush=True)
            time.sleep(args.delay)
    after = classify(fetch(f"{args.url}/waf-lab-{nonce}?probe=hello"))
    summary = {
        "url": args.url, "nonce": nonce, "generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "baseline": base_state, "after": after, "results": results,
        "passed": [f"{r['class']}/{r['variant']}" for r in results if r["state"] == "passed"],
        "blocked": [f"{r['class']}/{r['variant']}" for r in results if r["state"] == "blocked"],
    }
    (OUT / f"results-{nonce}.json").write_text(json.dumps(summary, indent=1))
    lines = [f"# WAF bypass lab {summary['generated']}", "",
             f"Target: `{args.url}` | baseline: {base_state} | akhir: {after}", "",
             f"Lolos WAF: **{len(summary['passed'])}** | diblokir: **{len(summary['blocked'])}**", "",
             "| Class | Variant | Status | State |", "|---|---|---:|---|"]
    for r in results:
        lines.append(f"| {r['class']} | {r['variant']} | {r['status']} | {r['state']} |")
    (OUT / "REPORT.md").write_text("\n".join(lines) + "\n")
    print(f"lolos={len(summary['passed'])} blocked={len(summary['blocked'])} -> {OUT}/REPORT.md", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
