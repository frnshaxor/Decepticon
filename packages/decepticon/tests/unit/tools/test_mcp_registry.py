"""Tests for the on-demand MCP registry (stdio transport)."""

from __future__ import annotations

import json
import os
import sys

import pytest

from decepticon.tools.mcp import registry as reg

_FAKE_SERVER = r"""
import json
import sys

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    if "id" not in msg:
        continue
    rid = msg["id"]
    method = msg.get("method")
    if method == "initialize":
        result = {"protocolVersion": "2024-11-05", "capabilities": {},
                  "serverInfo": {"name": "fake", "version": "1.0"}}
    elif method == "tools/list":
        result = {"tools": [{"name": "echo", "description": "echo arguments",
                             "inputSchema": {"type": "object"}}]}
    elif method == "tools/call":
        args = (msg.get("params") or {}).get("arguments") or {}
        result = {"content": [{"type": "text", "text": json.dumps(args)}],
                  "isError": False}
    else:
        result = {}
    print(json.dumps({"jsonrpc": "2.0", "id": rid, "result": result}), flush=True)
"""


@pytest.fixture
def fake_server(tmp_path):
    script = tmp_path / "fake_mcp.py"
    script.write_text(_FAKE_SERVER)
    return [sys.executable, str(script)]


@pytest.fixture
def fake_registry(monkeypatch, fake_server):
    info = {
        "name": "fake",
        "transport": "stdio",
        "command": fake_server[0],
        "args": fake_server[1:],
        "env": {"FAKE_MCP_TOKEN": "tok"},
        "cwd": "",
        "tools": [],
        "allowed_tools": None,
    }
    monkeypatch.setattr(reg, "_registry", {"fake": info})
    monkeypatch.setattr(reg, "_loaded", True)
    monkeypatch.setattr(
        reg, "get_host_integration", lambda: type("Host", (), {"read_policy": lambda self: None})()
    )
    return info


def test_stdio_argv_merges_env(fake_server):
    info = {
        "command": fake_server[0],
        "args": fake_server[1:],
        "env": {"EXTRA": "1"},
        "cwd": "/tmp",
    }
    argv, env, cwd = reg._stdio_argv(info)
    assert argv == fake_server
    assert env["EXTRA"] == "1"
    assert env["PATH"] == os.environ["PATH"]
    assert cwd == "/tmp"
    assert reg._stdio_argv({"command": ""}) is None


def test_stdio_rpc_lists_and_calls(fake_server):
    results = reg._stdio_rpc(
        fake_server,
        dict(os.environ),
        [
            ("initialize", reg._INIT_PARAMS, True),
            ("notifications/initialized", {}, False),
            ("tools/list", {}, True),
        ],
    )
    assert results[0]["serverInfo"]["name"] == "fake"
    assert results[-1]["tools"][0]["name"] == "echo"

    results = reg._stdio_rpc(
        fake_server,
        dict(os.environ),
        [
            ("initialize", reg._INIT_PARAMS, True),
            ("notifications/initialized", {}, False),
            ("tools/call", {"name": "echo", "arguments": {"x": 1}}, True),
        ],
    )
    assert reg._mcp_text(results[-1]) == '{"x": 1}'


def test_stdio_rpc_reports_closed_server(tmp_path):
    script = tmp_path / "close.py"
    # Read one request, then exit without replying: stdout closes mid-call.
    script.write_text("import sys\nsys.stdin.readline()\n")
    with pytest.raises(RuntimeError, match="closed stdout"):
        reg._stdio_rpc(
            [sys.executable, str(script)],
            dict(os.environ),
            [("initialize", reg._INIT_PARAMS, True)],
            timeout=10,
        )


def test_probe_mcp_lists_live_tools(fake_registry):
    out = json.loads(reg.probe_mcp.invoke({"connection": "fake"}))
    assert out["servers"]["fake"]["count"] == 1
    assert out["servers"]["fake"]["tools"][0]["name"] == "echo"


def test_call_mcp_stdio(fake_registry):
    out = json.loads(
        reg.call_mcp.invoke(
            {"connection": "fake", "tool_name": "echo", "arguments_json": '{"a": 2}'}
        )
    )
    assert out["is_error"] is False
    assert out["text"] == '{"a": 2}'


def test_call_mcp_respects_allowed_tools(fake_registry, monkeypatch):
    monkeypatch.setitem(fake_registry, "allowed_tools", ["echo"])
    denied = json.loads(
        reg.call_mcp.invoke({"connection": "fake", "tool_name": "other", "arguments_json": "{}"})
    )
    assert "not in allowed_tools" in denied["error"]
