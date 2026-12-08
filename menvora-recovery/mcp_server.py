#!/usr/bin/env python3
"""Decepticon MCP server (Menvora toolset), streamable-http.

Exposes the recovered custom tools over MCP so any MCP client can connect:

    /data/venvs/decepticon-mcp/bin/python mcp_server.py --host 127.0.0.1 --port 8765

Tools come from tools/ (waf_*, recon_deep, cve_fit, auto_chain, appsec_*,
web_cve_*). The heavy Decepticon runtime (LangGraph/engagements) is not needed
for these; register_menvora_tools() is reused as-is.

Auth: if DECEPTICON_MCP_TOKEN is set, every request must carry
`Authorization: Bearer <token>`. The server runs offensive tooling, so it is
never published without that.
"""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / "tools"))
sys.path.insert(0, str(HERE.parent / "packages" / "decepticon" / "decepticon" / "mcp_server"))

import uvicorn  # noqa: E402
from mcp.server.fastmcp import FastMCP  # noqa: E402
from mcp.server.transport_security import TransportSecuritySettings  # noqa: E402
from starlette.middleware.base import BaseHTTPMiddleware  # noqa: E402
from starlette.responses import JSONResponse  # noqa: E402

from tools_menvora import register_menvora_tools  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--name", default="decepticon")
    ap.add_argument("--stdio", action="store_true", help="stdio transport instead of HTTP")
    args = ap.parse_args()

    if args.stdio:
        m = FastMCP(args.name)
        register_menvora_tools(m)
        m.run(transport="stdio")
        return 0

    token = os.environ.get("DECEPTICON_MCP_TOKEN", "")
    # Behind the tunnel the Host header is the public hostname; FastMCP rejects
    # unknown hosts (421). Allow the hosts we actually serve.
    hosts = os.environ.get("DECEPTICON_MCP_HOSTS", "decepticon.franshaxor.web.id")
    allowed = ["127.0.0.1", "127.0.0.1:*", "localhost", "localhost:*"]
    for h in (x.strip() for x in hosts.split(",") if x.strip()):
        allowed += [h, f"{h}:*"]
    mcp = FastMCP(args.name, host=args.host, port=args.port,
                  transport_security=TransportSecuritySettings(
                      enable_dns_rebinding_protection=True, allowed_hosts=allowed))
    register_menvora_tools(mcp)

    if not token:
        mcp.run(transport="streamable-http")
        return 0

    class Bearer(BaseHTTPMiddleware):
        async def dispatch(self, request, call_next):
            if request.headers.get("authorization", "") != f"Bearer {token}":
                return JSONResponse({"error": "unauthorized"}, status_code=401)
            return await call_next(request)

    # ponytail: single shared token; swap for FastMCP auth/OAuth when more
    # than one client needs distinct identities.
    uvicorn.run(Bearer(mcp.streamable_http_app()), host=args.host, port=args.port,
                log_level="info")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
