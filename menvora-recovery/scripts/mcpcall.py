#!/usr/bin/env python3
"""Panggil satu tool MCP Decepticon di 127.0.0.1:8765 (tanpa Cloudflare).

    python mcpcall.py recon_deep '{"url":"https://host","depth":2}'
    python mcpcall.py manual_tools '{}'

Untuk tool yang butuh >100 detik (recon, sqlmap, lab) - lewat tunnel akan
kena 524 dari Cloudflare, jadi pakai jalur lokal ini.
"""
import asyncio
import json
import sys

from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client

TOKEN_FILE = "/etc/decepticon-mcp.env"


def token() -> str:
    for line in open(TOKEN_FILE):
        if line.startswith("DECEPTICON_MCP_TOKEN="):
            return line.split("=", 1)[1].strip()
    raise SystemExit("token tidak ada di " + TOKEN_FILE)


async def main() -> None:
    name = sys.argv[1]
    args = json.loads(sys.argv[2]) if len(sys.argv) > 2 else {}
    headers = {"Authorization": f"Bearer {token()}"}
    async with streamablehttp_client("http://127.0.0.1:8765/mcp", headers=headers) as (r, w, _):
        async with ClientSession(r, w) as s:
            await s.initialize()
            res = await s.call_tool(name, args)
            print(res.content[0].text if res.content else "")


asyncio.run(main())
