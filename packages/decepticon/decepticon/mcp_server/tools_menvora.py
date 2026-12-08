"""MCP registration of the recovered Menvora custom tools.

These are the custom-layer tools that lived on the old Decepticon MCP
(waf_*, web_cve_*). Implementations are in `menvora-recovery/tools/`.

Registration is best-effort: if the recovery directory is missing or an
implementation fails to import, the server starts without these tools.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

from mcp.server.fastmcp import FastMCP


def _tools_dir() -> Path:
    env = os.environ.get("MENVORA_TOOLS_DIR")
    if env:
        return Path(env)
    # <repo>/packages/decepticon/decepticon/mcp_server/tools_menvora.py
    return Path(__file__).resolve().parents[4] / "menvora-recovery" / "tools"


def register_menvora_tools(mcp: FastMCP) -> None:
    tools = _tools_dir()
    if not (tools / "waf.py").exists():
        return
    if str(tools) not in sys.path:
        sys.path.insert(0, str(tools))
    try:
        import appsec
        import auto_chain
        import recon_deep
        import waf
        import waf_chain
        import web_cve
    except Exception:  # noqa: BLE001 - never break server startup
        return

    @mcp.tool()
    def waf_classify(url: str) -> dict:
        """Classify a URL as Cloudflare edge, origin, or originless."""
        return waf.classify(url)

    @mcp.tool()
    def waf_origin(domain: str) -> dict:
        """Find candidate origin IPs behind a WAF for a domain."""
        return waf.origin(domain)

    @mcp.tool()
    def waf_learn(url: str, param: str, cls: str = "sqli") -> dict:
        """Record how the WAF reacts to payload classes on one parameter."""
        return waf.learn(url, param, cls)

    @mcp.tool()
    def waf_assess(url: str, params: list[str], cls: str = "sqli") -> dict:
        """Learn several parameters and write WAF-<host>.json."""
        return waf.assess(url, params, cls)

    @mcp.tool()
    def waf_chain(url: str) -> dict:
        """Run the WAF bypass matrix and build a chain plan from the result."""
        return waf_chain.run(url)

    @mcp.tool()
    def auto_chain(cve: str = "") -> dict:
        """Run (or list) the auto exploit chain for a reproduced CVE PoC."""
        if cve:
            return auto_chain.run_chain(cve)
        return {"chains": [str(p) for p in auto_chain.write_specs()]}

    @mcp.tool()
    def recon_deep(url: str, depth: int = 2) -> dict:
        """Deep host recon: tech, crawl, JS endpoints, params, sensitive paths."""
        return recon_deep.run(url, depth)

    @mcp.tool()
    def cve_fit(host: str) -> dict:
        """Match recon fingerprint of a host against the local CVE index."""
        return recon_deep.cve_fit(host)

    @mcp.tool()
    def appsec_discover(url: str) -> dict:
        """Crawl links, forms, scripts, robots and sitemap for one URL."""
        return appsec.discover(url)

    @mcp.tool()
    def appsec_session(url: str, email: str, password: str) -> dict:
        """Log in and persist cookies for later authenticated requests."""
        return appsec.session(url, email, password)

    @mcp.tool()
    def appsec_scan(url: str, cookie_file: str = "") -> dict:
        """Scan a host after a session is established."""
        return appsec.scan(url, cookie_file)

    @mcp.tool()
    def web_cve_lookup(cve: str) -> dict:
        """Look up one CVE in the local 2026 NVD index."""
        return web_cve.lookup(cve)

    @mcp.tool()
    def web_cve_match(product: str, version: str = "") -> dict:
        """Match a product fingerprint against the local CVE index."""
        return web_cve.match(product, version)
