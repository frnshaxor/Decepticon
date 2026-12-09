"""Local engagement viewer — live dashboard + JSON API.

Serves engagement data (findings, coverage, agent graph, notes) as JSON,
a single-page dashboard at ``/`` and a Server-Sent-Events stream at
``/api/events`` that tails ``events.jsonl``. Threaded stdlib server, no
external dependencies.

Usage: from the CLI, `decepticon view [run-name]` starts the server.
"""

from __future__ import annotations

import json
import os
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from langchain_core.tools import tool


def _json(data: Any) -> str:
    return json.dumps(data, indent=2, default=str, ensure_ascii=False)


def _workspace() -> Path:
    return Path(os.environ.get("DECEPTICON_WORKSPACE_PATH", "/workspace"))


def _sse_event(event: str, data: str) -> str:
    """Render one SSE frame; multi-line data is split into data fields."""
    payload = data.replace("\r\n", "\n").replace("\r", "\n")
    lines = "".join(f"data: {line}\n" for line in payload.split("\n"))
    return f"event: {event}\n{lines}\n"


def _read_new_events(path: Path, offset: int) -> tuple[list[str], int]:
    """Read complete new lines from ``path`` starting at byte ``offset``.

    Returns the decoded non-empty lines and the new offset. A partial
    trailing line is left unconsumed so the next poll can complete it.
    """
    if not path.exists():
        return [], offset
    with path.open("rb") as fh:
        fh.seek(offset)
        chunk = fh.read()
        consumed = chunk.rfind(b"\n") + 1
        if consumed <= 0:
            return [], offset
        offset += consumed
    lines = [raw.decode("utf-8", "replace") for raw in chunk[:consumed].splitlines() if raw.strip()]
    return lines, offset


_DASHBOARD_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Decepticon Engagement Viewer</title>
<style>
  :root { --bg:#0b0f14; --panel:#121821; --line:#1f2a37; --fg:#d7e0ea;
          --muted:#7d8b9c; --accent:#45e0b5; --hot:#ff5c7a; --warn:#ffb86b; }
  * { box-sizing:border-box; }
  body { margin:0; background:var(--bg); color:var(--fg);
         font:14px/1.45 ui-monospace, SFMono-Regular, Menlo, monospace; }
  header { display:flex; align-items:center; gap:12px; padding:14px 20px;
           border-bottom:1px solid var(--line); background:var(--panel); }
  header h1 { font-size:15px; margin:0; letter-spacing:.5px; }
  .dot { width:8px; height:8px; border-radius:50%; background:var(--accent);
         box-shadow:0 0 8px var(--accent); }
  .muted { color:var(--muted); }
  main { padding:20px; max-width:1400px; margin:0 auto; }
  .cards { display:grid; grid-template-columns:repeat(auto-fit,minmax(180px,1fr));
           gap:12px; margin-bottom:20px; }
  .card { background:var(--panel); border:1px solid var(--line); border-radius:10px;
          padding:14px 16px; }
  .card .label { color:var(--muted); font-size:11px; text-transform:uppercase;
                 letter-spacing:.8px; }
  .card .value { font-size:26px; margin-top:6px; color:var(--accent); }
  .grid { display:grid; grid-template-columns:1fr 1fr; gap:16px; }
  section { background:var(--panel); border:1px solid var(--line); border-radius:10px;
            padding:14px 16px; min-width:0; }
  section h2 { font-size:12px; text-transform:uppercase; letter-spacing:.8px;
               color:var(--muted); margin:0 0 10px; }
  table { width:100%; border-collapse:collapse; }
  th, td { text-align:left; padding:5px 6px; border-bottom:1px solid var(--line);
           font-size:12px; vertical-align:top; }
  th { color:var(--muted); font-weight:500; }
  .sev-critical { color:var(--hot); } .sev-high { color:#ff8a5c; }
  .sev-medium { color:var(--warn); } .sev-low { color:var(--accent); }
  #events { height:320px; overflow:auto; font-size:12px; }
  #events div { padding:2px 0; border-bottom:1px dotted var(--line);
                white-space:pre-wrap; word-break:break-all; }
  @media (max-width:900px) { .grid { grid-template-columns:1fr; } }
</style>
</head>
<body>
<header><span class="dot"></span><h1>DECEPTICON · ENGAGEMENT VIEWER</h1>
  <span class="muted" id="ws"></span></header>
<main>
  <div class="cards">
    <div class="card"><div class="label">Findings</div><div class="value" id="c-findings">0</div></div>
    <div class="card"><div class="label">Critical</div><div class="value" id="c-critical">0</div></div>
    <div class="card"><div class="label">Coverage entries</div><div class="value" id="c-coverage">0</div></div>
    <div class="card"><div class="label">Agents</div><div class="value" id="c-agents">0</div></div>
  </div>
  <div class="grid">
    <section><h2>Findings</h2><table>
      <thead><tr><th>ID</th><th>Severity</th><th>Title</th></tr></thead>
      <tbody id="findings"></tbody></table></section>
    <section><h2>Coverage</h2><table>
      <thead><tr><th>Surface</th><th>Risk area</th><th>Outcome</th></tr></thead>
      <tbody id="coverage"></tbody></table></section>
  </div>
  <section style="margin-top:16px"><h2>Live events</h2><div id="events"></div></section>
</main>
<script>
const token = new URLSearchParams(location.search).get("token") || "";
const q = token ? `?token=${encodeURIComponent(token)}` : "";
const esc = (v) => String(v ?? "").replace(/[&<>"']/g,
  (c) => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
async function get(path) {
  const r = await fetch(path + q); if (!r.ok) throw new Error(path + " " + r.status);
  return r.json();
}
async function refresh() {
  try {
    const status = await get("/api/status");
    document.getElementById("ws").textContent = status.workspace || "";
    const findings = await get("/api/findings");
    document.getElementById("c-findings").textContent = findings.total || 0;
    document.getElementById("c-critical").textContent =
      (findings.severity_counts || {}).critical || 0;
    document.getElementById("findings").innerHTML = (findings.findings || [])
      .slice(0, 100).map((f) => `<tr><td>${esc(f.id || "")}</td>
        <td class="sev-${esc(String(f.severity || "unknown").toLowerCase())}">${esc(f.severity || "")}</td>
        <td>${esc(f.title || "")}</td></tr>`).join("");
    const coverage = await get("/api/coverage");
    const entries = coverage.entries || [];
    document.getElementById("c-coverage").textContent = entries.length;
    document.getElementById("coverage").innerHTML = entries.slice(-100).reverse()
      .map((e) => `<tr><td>${esc(e.surface || "")}</td><td>${esc(e.risk_area || "")}</td>
        <td>${esc(e.outcome || "")}</td></tr>`).join("");
    const agents = await get("/api/agents");
    const graph = agents.agents || agents;
    document.getElementById("c-agents").textContent =
      Array.isArray(graph) ? graph.length : Object.keys(graph).length;
  } catch (e) { /* server may still be starting */ }
}
function appendEvent(text) {
  const box = document.getElementById("events");
  const row = document.createElement("div");
  row.textContent = text;
  box.prepend(row);
  while (box.childElementCount > 500) box.lastElementChild.remove();
}
function connectEvents() {
  const es = new EventSource("/api/events" + q);
  es.addEventListener("engagement", (e) => {
    try { const d = JSON.parse(e.data);
      appendEvent(`[${d.type || "event"}] ${d.agent ? d.agent + ": " : ""}${JSON.stringify(d.payload ?? d)}`);
    } catch { appendEvent(e.data); }
  });
  es.onerror = () => { es.close(); setTimeout(connectEvents, 3000); };
}
refresh(); setInterval(refresh, 5000); connectEvents();
</script>
</body>
</html>
"""


class ViewerHandler(BaseHTTPRequestHandler):
    """HTTP request handler serving engagement data."""

    workspace: Path = Path("/workspace")
    auth_token: str = ""

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        params = parse_qs(parsed.query)

        # Token auth check
        if self.auth_token:
            token = params.get("token", [""])[0]
            if token != self.auth_token:
                self._respond(401, {"error": "unauthorized"})
                return

        if path in ("/", "/dashboard"):
            self._respond_html(_DASHBOARD_HTML)
            return
        if path == "/api/events":
            self._stream_events()
            return

        routes: dict[str, Any] = {
            "/api/status": self._status,
            "/api/findings": self._findings,
            "/api/coverage": self._coverage,
            "/api/agents": self._agents,
            "/api/notes": self._notes,
            "/api/report": self._report,
            "/api/threat-models": self._threat_models,
        }

        handler = routes.get(path)
        if handler:
            try:
                data = handler()
                self._respond(200, data)
            except Exception as e:
                self._respond(500, {"error": str(e)})
        else:
            self._respond(404, {"error": "not found", "routes": list(routes.keys())})

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path == "/api/steer":
            # Live steering from viewer
            content_len = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(content_len).decode("utf-8")
            try:
                msg = json.loads(body)
                # Write to guidance inbox
                inbox = self.workspace / "guidance" / "inbox.jsonl"
                inbox.parent.mkdir(parents=True, exist_ok=True)
                with open(inbox, "a", encoding="utf-8") as f:
                    msg["timestamp"] = time.time()
                    msg["source"] = "viewer"
                    f.write(json.dumps(msg, default=str) + "\n")
                self._respond(200, {"steered": True})
            except json.JSONDecodeError:
                self._respond(400, {"error": "invalid JSON"})
        else:
            self._respond(404, {"error": "not found"})

    def _respond(self, code: int, data: Any) -> None:
        body = json.dumps(data, indent=2, default=str).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(body)

    def _respond_html(self, html: str) -> None:
        body = html.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _stream_events(self) -> None:
        """Tail ``events.jsonl`` as Server-Sent Events until the client leaves."""
        path = self.workspace / "events.jsonl"
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("X-Accel-Buffering", "no")
        self.end_headers()

        offset = 0
        try:
            self.wfile.write(b"retry: 3000\n\n")
            self.wfile.flush()
            while True:
                lines, offset = _read_new_events(path, offset)
                for line in lines:
                    self.wfile.write(_sse_event("engagement", line).encode("utf-8"))
                self.wfile.write(b": heartbeat\n\n")
                self.wfile.flush()
                time.sleep(1.0)
        except (BrokenPipeError, ConnectionResetError, OSError):
            return
        finally:
            self.close_connection = True

    def _status(self) -> dict:
        return {
            "workspace": str(self.workspace),
            "exists": self.workspace.exists(),
            "timestamp": time.time(),
        }

    def _findings(self) -> dict:
        d = self.workspace / "findings"
        if not d.exists():
            return {"findings": [], "total": 0}
        findings = []
        for p in sorted(d.glob("vuln-*.json")):
            try:
                f = json.loads(p.read_text("utf-8"))
                if not f.get("deleted"):
                    findings.append(f)
            except Exception:
                pass
        severity_counts: dict[str, int] = {}
        for f in findings:
            s = f.get("severity", "unknown")
            severity_counts[s] = severity_counts.get(s, 0) + 1
        return {"findings": findings, "total": len(findings), "severity_counts": severity_counts}

    def _coverage(self) -> dict:
        p = self.workspace / "coverage.json"
        if p.exists():
            try:
                return json.loads(p.read_text("utf-8"))
            except Exception:
                pass
        return {"entries": []}

    def _agents(self) -> dict:
        p = self.workspace / "agents" / "graph.json"
        if p.exists():
            try:
                return json.loads(p.read_text("utf-8"))
            except Exception:
                pass
        return {"agents": {}}

    def _notes(self) -> dict:
        p = self.workspace / "notes.json"
        if p.exists():
            try:
                return {"notes": json.loads(p.read_text("utf-8"))}
            except Exception:
                pass
        return {"notes": []}

    def _report(self) -> dict:
        p = self.workspace / "final_report.json"
        if p.exists():
            try:
                return json.loads(p.read_text("utf-8"))
            except Exception:
                pass
        return {"status": "in_progress"}

    def _threat_models(self) -> dict:
        d = self.workspace / "threat_models"
        if not d.exists():
            return {"models": []}
        models = []
        for p in d.glob("*.json"):
            try:
                models.append(json.loads(p.read_text("utf-8")))
            except Exception:
                pass
        return {"models": models}

    def log_message(self, format: str, *args: Any) -> None:
        pass  # Suppress default logging


def start_viewer(
    workspace: str = "",
    host: str = "127.0.0.1",
    port: int = 0,
    open_browser: bool = True,
    auth_token: str = "",
) -> dict[str, Any]:
    """Start the local viewer HTTP server.

    ``auth_token`` lets a long-running deployment keep a stable dashboard
    URL across restarts; empty means a fresh random token.
    """
    ws = Path(workspace) if workspace else _workspace()
    token = auth_token or secrets.token_urlsafe(32)

    handler_class = type("Handler", (ViewerHandler,), {"workspace": ws, "auth_token": token})
    server = ThreadingHTTPServer((host, port), handler_class)
    actual_port = server.server_address[1]

    url = f"http://{host}:{actual_port}/?token={token}"

    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    if open_browser:
        try:
            import webbrowser

            webbrowser.open(url)
        except Exception:
            pass

    return {
        "url": url,
        "host": host,
        "port": actual_port,
        "token": token,
        "workspace": str(ws),
    }


@tool
def start_engagement_viewer(host: str = "127.0.0.1", port: int = 0) -> str:
    """Start a local web viewer for the current engagement.

    WHEN TO USE: When the operator wants to inspect findings, coverage,
    agent status, or steer the engagement from a browser.

    Args:
        host: Bind address (default 127.0.0.1 for security)
        port: Port (default 0 = ephemeral)
    """
    result = start_viewer(host=host, port=port, open_browser=False)
    return _json(result)


VIEWER_TOOLS = [start_engagement_viewer]
