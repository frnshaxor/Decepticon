"""Tests for the local engagement viewer (dashboard + SSE)."""

from __future__ import annotations

import json
import socket
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from decepticon.tools.reporting.viewer import _read_new_events, _sse_event, start_viewer


def test_sse_event_single_and_multiline():
    assert _sse_event("engagement", '{"a":1}') == 'event: engagement\ndata: {"a":1}\n\n'
    assert _sse_event("x", "a\nb") == "event: x\ndata: a\ndata: b\n\n"


def test_read_new_events_handles_partial_lines(tmp_path: Path):
    path = tmp_path / "events.jsonl"
    path.write_text('{"a":1}\n{"b":')

    lines, offset = _read_new_events(path, 0)
    assert lines == ['{"a":1}']
    assert offset == len('{"a":1}\n')

    with path.open("a") as fh:
        fh.write("2}\n")
    lines, offset = _read_new_events(path, offset)
    assert lines == ['{"b":2}']
    assert _read_new_events(path, offset) == ([], offset)
    assert _read_new_events(tmp_path / "missing.jsonl", 7) == ([], 7)


def _workspace(tmp_path: Path) -> Path:
    (tmp_path / "findings").mkdir()
    (tmp_path / "findings" / "vuln-1.json").write_text(
        json.dumps({"id": "FIND-01", "severity": "critical", "title": "RCE"})
    )
    (tmp_path / "coverage.json").write_text(
        json.dumps(
            {
                "entries": [
                    {"surface": "https://x/login", "risk_area": "auth", "outcome": "reported"}
                ]
            }
        )
    )
    (tmp_path / "events.jsonl").write_text('{"type":"tool_call","payload":{"tool":"bash"}}\n')
    return tmp_path


def _get(url: str) -> tuple[int, bytes]:
    with urllib.request.urlopen(url, timeout=10) as resp:
        return resp.status, resp.read()


def test_dashboard_and_api_require_token(tmp_path: Path):
    info = start_viewer(workspace=str(_workspace(tmp_path)), open_browser=False)
    base = f"http://{info['host']}:{info['port']}"

    status, body = _get(f"{base}/?token={info['token']}")
    assert status == 200
    assert b"ENGAGEMENT VIEWER" in body

    status, body = _get(f"{base}/api/status?token={info['token']}")
    assert status == 200
    assert json.loads(body)["workspace"] == str(tmp_path)

    status, body = _get(f"{base}/api/findings?token={info['token']}")
    assert json.loads(body)["total"] == 1

    with pytest.raises(urllib.error.HTTPError) as exc:
        _get(f"{base}/api/status?token=wrong")
    assert exc.value.code == 401


def test_start_viewer_accepts_fixed_token(tmp_path: Path):
    info = start_viewer(
        workspace=str(_workspace(tmp_path)), open_browser=False, auth_token="fixed-token"
    )
    assert info["token"] == "fixed-token"
    status, _ = _get(f"http://{info['host']}:{info['port']}/api/status?token=fixed-token")
    assert status == 200


def test_event_stream_emits_sse_frames(tmp_path: Path):
    info = start_viewer(workspace=str(_workspace(tmp_path)), open_browser=False)
    request = (
        f"GET /api/events?token={info['token']} HTTP/1.1\r\n"
        f"Host: {info['host']}\r\nConnection: close\r\n\r\n"
    )
    with socket.create_connection((info["host"], info["port"]), timeout=5) as sock:
        sock.sendall(request.encode())
        sock.settimeout(5)
        data = b""
        while b"retry: 3000" not in data:
            chunk = sock.recv(4096)
            if not chunk:
                break
            data += chunk
    assert b"text/event-stream" in data
    assert b"retry: 3000" in data
