"""oob: kanal callback untuk membuktikan temuan blind (SSRF, XXE, RCE, log4j).

Kenapa perlu: bukti in-band hanya ada kalau target membalas. Blind SSRF atau
RCE via DNS tidak membalas apa pun, jadi tanpa callback verdict-nya "mungkin" dan
itu sumber false positive terbesar.

Cara kerja:
  - listener HTTP kecil di 127.0.0.1:8767, dipublikasikan sebagai
    oob.franshaxor.web.id lewat tunnel yang sudah ada;
  - tiap uji memakai token acak: https://oob.franshaxor.web.id/<token>
  - payload (URL, header, DNS-over-HTTP, dsb.) ditembak ke target; kalau target
    benar-benar mengeksekusi, dia memanggil balik dan event tercatat;
  - oob_poll(token) mengembalikan hit: method, path, query, header, body, IP, waktu.

Batasan jujur: ini callback HTTP saja. Callback DNS murni (tanpa HTTP) tidak
tertangkap karena kita tidak punya server DNS otoritatif.

    python menvora_tools.py oob_token --note "ssrf /fetch"
    python menvora_tools.py oob_poll <token>
    python tools/oob.py --serve --port 8767
"""
from __future__ import annotations

import argparse
import json
import os
import secrets
import time
from pathlib import Path

OOB_HOST = os.environ.get("DECEPTICON_OOB_HOST", "oob.franshaxor.web.id")
STORE = Path(os.environ.get("DECEPTICON_OOB_DIR", str(Path.home() / ".decepticon" / "oob")))
TOKENS = STORE / "tokens.json"
EVENTS = STORE / "events.jsonl"


def _load_tokens() -> dict:
    if not TOKENS.exists():
        return {}
    try:
        return json.loads(TOKENS.read_text())
    except json.JSONDecodeError:
        return {}


def _save_tokens(data: dict) -> None:
    STORE.mkdir(parents=True, exist_ok=True)
    TOKENS.write_text(json.dumps(data, indent=1))


def new_token(note: str = "") -> dict:
    """Buat token callback baru dan kembalikan URL siap pakai."""
    token = secrets.token_hex(6)
    data = _load_tokens()
    data[token] = {"note": note, "created": int(time.time()), "url": f"https://{OOB_HOST}/{token}"}
    _save_tokens(data)
    return {"token": token, "url": f"https://{OOB_HOST}/{token}", "note": note}


def poll(token: str) -> dict:
    """Semua callback yang pernah masuk untuk token ini."""
    hits = []
    if EVENTS.exists():
        for line in EVENTS.read_text(errors="replace").splitlines():
            try:
                ev = json.loads(line)
            except json.JSONDecodeError:
                continue
            if token in (ev.get("path", "") + " " + ev.get("query", "") + " " + ev.get("body", "")):
                hits.append(ev)
    meta = _load_tokens().get(token, {})
    return {"token": token, "url": meta.get("url", f"https://{OOB_HOST}/{token}"),
            "note": meta.get("note", ""), "hits": len(hits), "events": hits[-20:],
            "confirmed": bool(hits)}


def token_list() -> dict:
    tokens = _load_tokens()
    out = []
    for tok, meta in sorted(tokens.items(), key=lambda kv: -kv[1].get("created", 0)):
        out.append({"token": tok, **meta, "hits": poll(tok)["hits"]})
    return {"tokens": out}


def clear(token: str = "") -> dict:
    if not token:
        if EVENTS.exists():
            EVENTS.unlink()
        return {"cleared": "events"}
    data = _load_tokens()
    data.pop(token, None)
    _save_tokens(data)
    return {"cleared": token}


def record(method: str, path: str, query: str, headers: dict, body: str, ip: str) -> dict:
    """Simpan satu callback. Dipanggil listener, juga bisa dipakai di unit test."""
    ev = {"ts": int(time.time()), "method": method, "path": path, "query": query,
          "ip": ip, "ua": headers.get("user-agent", ""), "host": headers.get("host", ""),
          "body": body[:2000]}
    STORE.mkdir(parents=True, exist_ok=True)
    with EVENTS.open("a") as fh:
        fh.write(json.dumps(ev) + "\n")
    return ev


def build_app():
    """Aplikasi Starlette listener; route apa pun dicatat."""
    from starlette.applications import Starlette
    from starlette.requests import Request
    from starlette.responses import PlainTextResponse
    from starlette.routing import Route

    async def catch(request: Request):
        body = (await request.body()).decode("utf-8", "replace")
        ip = request.headers.get("cf-connecting-ip") or (request.client.host if request.client else "")
        ev = record(request.method, request.url.path, request.url.query,
                    dict(request.headers), body, ip)
        return PlainTextResponse(f"ok {ev['ts']}")

    return Starlette(routes=[Route("/{path:path}", catch, methods=["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"])])


def serve(host: str, port: int) -> int:
    import uvicorn

    uvicorn.run(build_app(), host=host, port=port, log_level="info")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--serve", action="store_true")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8767)
    ap.add_argument("--note", default="")
    ap.add_argument("--poll", default="")
    args = ap.parse_args(argv)
    if args.serve:
        return serve(args.host, args.port)
    if args.poll:
        print(json.dumps(poll(args.poll), indent=1))
        return 0
    print(json.dumps(new_token(args.note), indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
