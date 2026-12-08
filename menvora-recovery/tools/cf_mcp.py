#!/usr/bin/env python3
"""Cloudflare MCP (self-hosted, token login) for an account other than the one
already wired into opencode. Login happens through the MCP itself:

    cf_login(token)   -> verify against api.cloudflare.com, store 0600
    cf_whoami()       -> which accounts/zones the stored token can see
    cf_api(...)       -> any REST call, same token

Token lives in /etc/cloudflare-mcp.env (mode 0600). Never printed back.

    python cf_mcp.py --stdio
"""
from __future__ import annotations

import argparse
import json
import os
import urllib.error
import urllib.request
from pathlib import Path

TOKEN_FILE = Path("/etc/cloudflare-mcp.env")
API = "https://api.cloudflare.com/client/v4"


def _token() -> str:
    env = os.environ.get("CLOUDFLARE_API_TOKEN", "")
    if env:
        return env
    if TOKEN_FILE.exists():
        for line in TOKEN_FILE.read_text().splitlines():
            if line.startswith("CLOUDFLARE_API_TOKEN="):
                return line.split("=", 1)[1].strip()
    return ""


def _call(method: str, path: str, body: dict | None = None, token: str = "") -> dict:
    token = token or _token()
    if not token:
        return {"ok": False, "error": "belum login: pakai cf_login(token)"}
    data = json.dumps(body).encode() if body else None
    req = urllib.request.Request(f"{API}{path}", data=data, method=method)
    req.add_header("Authorization", f"Bearer {token}")
    req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        try:
            return json.loads(e.read() or b"{}")
        except json.JSONDecodeError:
            return {"ok": False, "error": f"HTTP {e.code}"}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}


def whoami() -> dict:
    v = _call("GET", "/user/tokens/verify")
    if not v.get("success"):
        if v.get("error"):
            return {"ok": False, "error": v["error"]}
        return {"ok": False, "error": (v.get("errors") or [{}])[0].get("message", "token ditolak")}
    accounts = []
    for a in (_call("GET", "/accounts").get("result") or []):
        zones = [z["name"] for z in (_call("GET", f"/zones?account.id={a['id']}&per_page=50").get("result") or [])]
        accounts.append({"name": a["name"], "id": a["id"], "zones": zones})
    return {"ok": True, "token_status": v["result"].get("status"), "accounts": accounts}


def login(token: str) -> dict:
    probe = _call("GET", "/user/tokens/verify", token=token)
    if not probe.get("success") and probe.get("error"):
        return {"ok": False, "error": probe["error"]}
    if not probe.get("success"):
        return {"ok": False, "error": (probe.get("errors") or [{}])[0].get("message", "token ditolak")}
    umask = os.umask(0o077)
    try:
        TOKEN_FILE.parent.mkdir(parents=True, exist_ok=True)
        TOKEN_FILE.write_text(f"CLOUDFLARE_API_TOKEN={token.strip()}\n")
        os.chmod(TOKEN_FILE, 0o600)
    finally:
        os.umask(umask)
    return {"ok": True, "stored": str(TOKEN_FILE), **whoami()}


def register(mcp) -> None:
    @mcp.tool()
    def cf_login(token: str) -> dict:
        """Verify a Cloudflare API token, store it (0600), report accounts and zones."""
        return login(token)

    @mcp.tool()
    def cf_whoami() -> dict:
        """Accounts and zones visible to the stored token."""
        return whoami()

    @mcp.tool()
    def cf_api(method: str, path: str, body: str = "") -> dict:
        """Raw Cloudflare API call, e.g. method=GET path=/zones, or POST + JSON body."""
        try:
            parsed = json.loads(body) if body.strip() else None
        except json.JSONDecodeError as exc:
            return {"ok": False, "error": f"body bukan JSON: {exc}"}
        return _call(method.upper(), path if path.startswith("/") else "/" + path, parsed)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--stdio", action="store_true")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8766)
    args = ap.parse_args()

    from mcp.server.fastmcp import FastMCP

    mcp = FastMCP("cloudflare", host=args.host, port=args.port)
    register(mcp)
    if args.stdio:
        mcp.run(transport="stdio")
    else:
        mcp.run(transport="streamable-http")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
