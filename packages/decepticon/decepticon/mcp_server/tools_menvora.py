"""MCP registration of the recovered Menvora custom tools.

These are the custom-layer tools that lived on the old Decepticon MCP
(waf_*, web_cve_*). Implementations are in `menvora-recovery/tools/`.

Registration is best-effort: if the recovery directory is missing or an
implementation fails to import, the server starts without these tools.
"""

from __future__ import annotations

import os
import sys
import json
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
        import implant
        import manual
        import oob
        import recon_deep
        import reconcile
        import reflect
        import taint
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
    async def waf_chain(url: str) -> dict:
        """Run the WAF bypass matrix and build a chain plan from the result."""
        import anyio
        import waf_chain as waf_mod

        return await anyio.to_thread.run_sync(waf_mod.run, url)

    @mcp.tool()
    async def auto_chain(cve: str = "") -> dict:
        """Run (or list) the auto exploit chain for a reproduced CVE PoC."""
        import anyio
        import auto_chain as chain_mod

        if cve:
            return await anyio.to_thread.run_sync(chain_mod.run_chain, cve)
        return {"chains": [str(p) for p in await anyio.to_thread.run_sync(chain_mod.write_specs)]}

    @mcp.tool()
    async def recon_deep(url: str, depth: int = 2) -> dict:
        """Deep host recon: tech, crawl, JS endpoints, params, sensitive paths."""
        import anyio
        import recon_deep as recon_mod

        return await anyio.to_thread.run_sync(recon_mod.run, url, depth)

    @mcp.tool()
    def cve_fit(host: str) -> dict:
        """Match recon fingerprint of a host against the local CVE index."""
        import recon_deep as recon_mod

        return recon_mod.cve_fit(host)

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
    async def taint_scan(path: str) -> dict:
        """Source-to-sink call chains in Python/PHP/JS code (static candidates)."""
        import anyio
        import taint as taint_mod

        return await anyio.to_thread.run_sync(taint_mod.scan, Path(path))

    @mcp.tool()
    async def reconcile_findings(files: list[str], out: str = "") -> dict:
        """Merge findings from several tools into one ranked exploitation queue."""
        import anyio

        report = await anyio.to_thread.run_sync(lambda: reconcile.reconcile(reconcile.load(files)))
        if out:
            Path(out).write_text(json.dumps(report, indent=1))
        return report

    @mcp.tool()
    def oob_token(note: str = "") -> dict:
        """Create a callback token; returns the URL to plant in a blind payload."""
        return oob.new_token(note)

    @mcp.tool()
    def oob_poll(token: str) -> dict:
        """Check whether a token received callbacks (proves blind SSRF/XXE/RCE)."""
        return oob.poll(token)

    @mcp.tool()
    def oob_list() -> dict:
        """All callback tokens with hit counts."""
        return oob.token_list()

    @mcp.tool()
    def summarize_output(text: str, budget: int = 4000) -> dict:
        """Compress long tool output, keeping errors and evidence markers."""
        return reflect.summarize(text, budget)

    @mcp.tool()
    def reflect_finding(finding: dict) -> dict:
        """Grade one finding: evidence level, confidence, reasons, next action."""
        return reflect.reflect(finding)

    @mcp.tool()
    def manual_open(target: str, note: str = "") -> dict:
        """Start a manual exploitation session against one target."""
        return manual.open_session(target, note)

    @mcp.tool()
    def manual_request(session: str, method: str, path: str, headers: dict | None = None,
                       body: str = "", form: dict | None = None) -> dict:
        """Send a raw HTTP request in the session (cookies persist, everything is logged)."""
        return manual.request(session, method, path, headers, body, form)

    @mcp.tool()
    def manual_shell(session: str, cmd: str, timeout: int = 120) -> dict:
        """Run a local command in the session directory (payload building, encoding)."""
        return manual.shell(session, cmd, timeout)

    @mcp.tool()
    def manual_listener(session: str, port: int = 4444) -> dict:
        """Start a TCP listener and catch a reverse shell (same-network targets)."""
        return manual.listener(session, port)

    @mcp.tool()
    def manual_listener_poll(session: str) -> dict:
        """Read new output from the caught shell."""
        return manual.listener_poll(session)

    @mcp.tool()
    def manual_listener_send(session: str, data: str) -> dict:
        """Send commands to the caught shell."""
        return manual.listener_send(session, data)

    @mcp.tool()
    def manual_listener_stop(session: str) -> dict:
        """Stop the listener and close the shell."""
        return manual.listener_stop(session)

    @mcp.tool()
    def manual_payload(kind: str, lhost: str = "", lport: int = 0, os_name: str = "linux") -> dict:
        """Payload library: reverse_shell, bind_shell, web_shell, sqli, xss, lfi, ssrf, ssti, xxe, http_beacon."""
        return manual.payload(kind, lhost, lport, os_name)

    @mcp.tool()
    def manual_tools() -> dict:
        """External manual tools that are installed, grouped by category."""
        return manual.tools()

    @mcp.tool()
    async def manual_run(session: str, tool: str, args: str = "", timeout: int = 300) -> dict:
        """Run a whitelisted manual tool (sqlmap, commix, dalfox, chisel, certipy, ...) in the session."""
        import anyio

        return await anyio.to_thread.run_sync(manual.run_tool, session, tool, args, timeout)

    @mcp.tool()
    async def privesc_enum(session: str, os_name: str = "linux", timeout: int = 300) -> dict:
        """Run PEASS on this machine and extract sudo/SUID/creds/CVE hits."""
        import anyio

        return await anyio.to_thread.run_sync(manual.privesc_enum, session, os_name, timeout)

    @mcp.tool()
    def manual_note(session: str, text: str) -> dict:
        """Attach a note to the session transcript."""
        return manual.note(session, text)

    @mcp.tool()
    def manual_log(session: str, limit: int = 50) -> dict:
        """Transcript entries for the session."""
        return manual.log(session, limit)

    @mcp.tool()
    def manual_close(session: str) -> dict:
        """Close the session and summarize what was done."""
        return manual.close_session(session)

    @mcp.tool()
    async def implant_chain(target: str, upload: str, field: str = "f") -> dict:
        """Upload the PHP implant to an upload endpoint and prove code execution (L4)."""
        import anyio
        import auto_chain as chain_mod

        return await anyio.to_thread.run_sync(chain_mod.deploy_implant, target, upload, field)

    @mcp.tool()
    def implant_build(key: str = "") -> dict:
        """Build the PHP implant (all variants, polyglot, loader) and report detection metrics."""
        return implant.build(key)

    @mcp.tool()
    async def implant_lab(timeout: int = 300) -> dict:
        """Run the hardened shared-hosting lab against the implant; returns PASS/FAIL."""
        import anyio

        return await anyio.to_thread.run_sync(implant.lab, timeout)

    @mcp.tool()
    def web_cve_lookup(cve: str) -> dict:
        """Look up one CVE in the local 2026 NVD index."""
        return web_cve.lookup(cve)

    @mcp.tool()
    def web_cve_match(product: str, version: str = "") -> dict:
        """Match a product fingerprint against the local CVE index."""
        return web_cve.match(product, version)
