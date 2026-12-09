"""Generic MCP client registry — dynamic discovery and dispatch.

Instead of fixed MCP mounts (e.g. Ghidra MCP), this registry loads MCP
server configs from ~/.decepticon/mcp-servers.json and provides tools for
agents to discover and call tools on any connected server dynamically.

Tools are NOT pre-registered in the system prompt (zero context cost).
Agents discover them on demand via list_mcps/search_mcp_tools/call_mcp.
"""

from __future__ import annotations

import json
import os
import queue
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

from langchain_core.tools import tool

from decepticon_core.contracts.host_integration import get_host_integration


def _json(data: Any) -> str:
    return json.dumps(data, indent=2, default=str, ensure_ascii=False)


MCP_CONFIG_PATHS = [
    Path.home() / ".decepticon" / "mcp-servers.json",
    Path("/etc/decepticon/mcp-servers.json"),
]

_registry: dict[str, dict] = {}
_lock = threading.Lock()
_loaded = False


def _load_config() -> list[dict]:
    for p in MCP_CONFIG_PATHS:
        if p.exists():
            try:
                data = json.loads(p.read_text("utf-8"))
                if isinstance(data, list):
                    return data
            except (OSError, json.JSONDecodeError):
                continue
    return []


def _ensure_loaded() -> None:
    global _loaded
    if _loaded:
        return
    with _lock:
        if _loaded:
            return
        servers = _load_config()
        for server in servers:
            name = server.get("name", "")
            if not name:
                continue
            _registry[name] = {
                "name": name,
                "transport": server.get("transport", "stdio"),
                "url": server.get("url", ""),
                "command": server.get("command", ""),
                "args": server.get("args", []),
                "env": server.get("env", {}),
                "cwd": server.get("cwd", ""),
                "description": server.get("description", ""),
                "tools": server.get("tools", []),
                "allowed_tools": server.get("allowed_tools"),
                "status": "configured",
                "last_check": None,
            }
        _loaded = True


def _stdio_argv(info: dict[str, Any]) -> tuple[list[str], dict[str, str], str | None] | None:
    """Build argv/env/cwd for a stdio MCP server, or ``None`` if unconfigured."""
    command = str(info.get("command") or "").strip()
    if not command:
        return None
    argv = [command, *[str(a) for a in info.get("args") or []]]
    env = dict(os.environ)
    raw_env = info.get("env") or {}
    if isinstance(raw_env, dict):
        env.update({str(k): str(v) for k, v in raw_env.items()})
    cwd = str(info.get("cwd") or "") or None
    return argv, env, cwd


def _stdio_rpc(
    argv: list[str],
    env: dict[str, str],
    actions: list[tuple[str, dict[str, Any], bool]],
    *,
    cwd: str | None = None,
    timeout: float = 120.0,
) -> list[dict[str, Any]]:
    """Speak newline-delimited JSON-RPC to a stdio MCP server.

    ``actions`` is a list of ``(method, params, expect_response)``. The
    process is spawned for this call, initialized, driven through the
    actions, then terminated. stderr is discarded so a chatty server
    cannot deadlock on a full pipe.
    """
    proc = subprocess.Popen(
        argv,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        bufsize=1,
        env=env,
        cwd=cwd,
    )
    stdin, stdout = proc.stdin, proc.stdout
    assert stdin is not None and stdout is not None
    lines: queue.Queue[str | None] = queue.Queue()

    def _pump() -> None:
        try:
            for line in stdout:
                lines.put(line)
        finally:
            lines.put(None)

    threading.Thread(target=_pump, daemon=True).start()

    responses: list[dict[str, Any]] = []
    request_id = 0
    deadline = time.monotonic() + timeout
    try:
        for method, params, expect in actions:
            message: dict[str, Any] = {"jsonrpc": "2.0", "method": method, "params": params}
            if expect:
                request_id += 1
                message["id"] = request_id
            stdin.write(json.dumps(message) + "\n")
            stdin.flush()
            if not expect:
                continue
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError(f"MCP stdio call timed out after {timeout:.0f}s")
                line = lines.get(timeout=remaining)
                if line is None:
                    raise RuntimeError("MCP server closed stdout before replying")
                try:
                    payload = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if payload.get("id") != request_id:
                    continue
                if "error" in payload:
                    raise RuntimeError(f"MCP error: {payload['error']}")
                result = payload.get("result")
                responses.append(result if isinstance(result, dict) else {"result": result})
                break
    finally:
        try:
            proc.terminate()
            proc.wait(timeout=5)
        except Exception:
            proc.kill()
    return responses


_INIT_PARAMS: dict[str, Any] = {
    "protocolVersion": "2024-11-05",
    "capabilities": {},
    "clientInfo": {"name": "decepticon-mcp-registry", "version": "1.0"},
}


def _mcp_text(result: dict[str, Any]) -> str:
    """Flatten an MCP tool result's content blocks into text."""
    parts: list[str] = []
    for block in result.get("content") or []:
        if isinstance(block, dict) and block.get("type") == "text":
            parts.append(str(block.get("text", "")))
    return "\n".join(parts)


@tool
def list_mcps() -> str:
    """List all configured MCP server connections.

    WHEN TO USE: To discover what MCP servers are available for tool
    discovery. Shows connection status and tool counts.
    """
    host = get_host_integration()
    policy = host.read_policy()
    if policy is not None:
        return host.mcp_list_connections(policy)
    _ensure_loaded()
    connections = []
    for name, info in _registry.items():
        connections.append(
            {
                "name": name,
                "description": info.get("description", ""),
                "transport": info.get("transport"),
                "status": info.get("status"),
                "tool_count": len(info.get("tools", [])),
            }
        )
    return _json({"connections": connections, "total": len(connections)})


@tool
def search_mcp_tools(connection: str = "", query: str = "", limit: int = 20) -> str:
    """Search for tools across MCP connections.

    WHEN TO USE: When you need a capability not in the standard toolset.
    Search by name or description to find relevant MCP tools.

    Args:
        connection: Filter to a specific MCP connection name
        query: Search in tool names and descriptions
        limit: Max results (default 20)
    """
    host = get_host_integration()
    policy = host.read_policy()
    if policy is not None:
        return host.mcp_search(policy, connection, query, limit)
    _ensure_loaded()
    results = []

    for name, info in _registry.items():
        if connection and name != connection:
            continue
        for t in info.get("tools", []):
            tool_name = t.get("name", "") if isinstance(t, dict) else str(t)
            tool_desc = t.get("description", "") if isinstance(t, dict) else ""

            if query:
                q = query.lower()
                if q not in tool_name.lower() and q not in tool_desc.lower():
                    continue

            results.append(
                {
                    "connection": name,
                    "tool": tool_name,
                    "description": tool_desc[:200],
                }
            )
            if len(results) >= limit:
                break

    return _json({"results": results, "total": len(results)})


@tool
def get_mcp_tool_schema(connection: str, tool_name: str) -> str:
    """Get the input schema for a specific MCP tool.

    WHEN TO USE: Before calling an MCP tool, get its schema to
    understand required parameters.
    """
    host = get_host_integration()
    policy = host.read_policy()
    if policy is not None:
        return host.mcp_tool_schema(policy, connection, tool_name)
    _ensure_loaded()
    info = _registry.get(connection)
    if not info:
        return _json({"error": f"connection not found: {connection}"})

    for t in info.get("tools", []):
        name = t.get("name", "") if isinstance(t, dict) else str(t)
        if name == tool_name:
            return _json(
                {
                    "connection": connection,
                    "tool": tool_name,
                    "schema": t.get("inputSchema", t.get("schema", {}))
                    if isinstance(t, dict)
                    else {},
                    "description": t.get("description", "") if isinstance(t, dict) else "",
                }
            )
    return _json({"error": f"tool not found: {tool_name} in {connection}"})


@tool
def call_mcp(connection: str, tool_name: str, arguments_json: str = "{}") -> str:
    """Call a tool on an MCP server.

    WHEN TO USE: After finding a relevant MCP tool via search_mcp_tools,
    call it with the required arguments.

    Args:
        connection: The MCP connection name
        tool_name: The tool to call
        arguments_json: JSON string of tool arguments
    """
    host = get_host_integration()
    policy = host.read_policy()
    if policy is not None:
        return host.mcp_call(policy, connection, tool_name, arguments_json)
    _ensure_loaded()
    info = _registry.get(connection)
    if not info:
        return _json({"error": f"connection not found: {connection}"})

    try:
        args = json.loads(arguments_json) if arguments_json.strip() else {}
    except json.JSONDecodeError:
        return _json({"error": "invalid arguments_json"})

    # Check allowed_tools filter
    allowed = info.get("allowed_tools")
    if allowed and tool_name not in allowed:
        return _json({"error": f"tool '{tool_name}' not in allowed_tools for {connection}"})

    # Dispatch based on transport
    transport = info.get("transport", "stdio")
    url = info.get("url", "")

    if transport == "stdio":
        stdio = _stdio_argv(info)
        if stdio is None:
            return _json({"error": f"stdio server {connection!r} has no command configured"})
        argv, env, cwd = stdio
        try:
            results = _stdio_rpc(
                argv,
                env,
                [
                    ("initialize", _INIT_PARAMS, True),
                    ("notifications/initialized", {}, False),
                    ("tools/call", {"name": tool_name, "arguments": args}, True),
                ],
                cwd=cwd,
            )
        except (OSError, RuntimeError, TimeoutError) as exc:
            return _json({"error": f"{type(exc).__name__}: {exc}"})
        result = results[-1] if results else {}
        return _json(
            {
                "connection": connection,
                "tool": tool_name,
                "result": result,
                "text": _mcp_text(result),
                "is_error": bool(result.get("isError")),
            }
        )

    if transport == "http" and url:
        import httpx

        try:
            resp = httpx.post(
                f"{url.rstrip('/')}/tools/{tool_name}",
                json={"arguments": args},
                timeout=60.0,
                headers={"Content-Type": "application/json"},
            )
            return _json(
                {
                    "result": resp.json() if resp.status_code == 200 else resp.text,
                    "status_code": resp.status_code,
                }
            )
        except Exception as e:
            return _json({"error": f"{type(e).__name__}: {e}"})

    return _json(
        {
            "error": f"unsupported transport: {transport}",
            "hint": "Only 'http' transport is currently supported for direct calls",
        }
    )


@tool
def probe_mcp(connection: str = "") -> str:
    """Connect to configured MCP server(s) and list their live tools.

    WHEN TO USE: To discover what an MCP server actually exposes before
    calling it (the config file's cached tool list may be empty or stale).

    Args:
        connection: Server name; empty probes every configured server.
    """
    _ensure_loaded()
    names = [connection] if connection else list(_registry)
    if not names:
        return _json({"servers": {}, "error": "no MCP servers configured"})

    servers: dict[str, Any] = {}
    for name in names:
        info = _registry.get(name)
        if info is None:
            servers[name] = {"error": f"connection not found: {name}"}
            continue
        if info.get("transport") != "stdio":
            servers[name] = {
                "error": "probe_mcp supports stdio servers only",
                "transport": info.get("transport"),
            }
            continue
        stdio = _stdio_argv(info)
        if stdio is None:
            servers[name] = {"error": "no command configured"}
            continue
        argv, env, cwd = stdio
        try:
            results = _stdio_rpc(
                argv,
                env,
                [
                    ("initialize", _INIT_PARAMS, True),
                    ("notifications/initialized", {}, False),
                    ("tools/list", {}, True),
                ],
                cwd=cwd,
            )
        except (OSError, RuntimeError, TimeoutError) as exc:
            servers[name] = {"error": f"{type(exc).__name__}: {exc}"}
            continue
        raw_tools = results[-1].get("tools", []) if results else []
        tools = [
            {
                "name": t.get("name", ""),
                "description": str(t.get("description", ""))[:200],
            }
            for t in raw_tools
            if isinstance(t, dict)
        ]
        servers[name] = {"count": len(tools), "tools": tools}

    return _json({"servers": servers})


MCP_REGISTRY_TOOLS = [
    list_mcps,
    search_mcp_tools,
    get_mcp_tool_schema,
    call_mcp,
    probe_mcp,
]
