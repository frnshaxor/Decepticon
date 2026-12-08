"""reconcile: gabungkan temuan dari banyak tool jadi satu antrean exploit.

Masalah: taint, recon, CVE fit, WAF chain, dan auto_chain masing-masing menulis
format sendiri. Akibatnya temuan yang sama muncul berkali-kali, dan temuan
lemah bisa terlihat setara dengan temuan yang sudah terbukti.

Aturan:
  - normalisasi kelas (sql_injection -> sqli, command_injection -> rce, ...)
  - kunci grup = (host, path, param, kelas)
  - level bukti = yang tertinggi di grup; sumber digabung, bukan dipilih satu
  - status: confirmed (level >= 2 atau OOB), candidate (level 1), rejected (0)
  - skor = level*10 + bukti statis + bonus multi-sumber

    python menvora_tools.py reconcile out/taint.json out/auto-chain.json
    python menvora_tools.py reconcile findings/*.json --out queue.json
"""
from __future__ import annotations

import argparse
import json
import re
import urllib.parse
from pathlib import Path

CLASS_MAP = {
    "sql_injection": "sqli", "sql": "sqli", "sqli": "sqli",
    "command_injection": "rce", "os_command": "rce", "code_injection": "rce",
    "rce": "rce", "deserialization": "deserialization",
    "path_traversal": "file", "lfi": "file", "file": "file", "arbitrary_file_read": "file",
    "ssrf": "ssrf", "xss": "xss", "ssti": "ssti", "idor": "idor",
    "auth_bypass": "auth", "authentication": "auth", "authorization": "auth", "header": "header",
}
SEVERITY = {"rce": 5, "deserialization": 5, "sqli": 4, "ssti": 4, "ssrf": 3, "file": 3,
            "auth": 3, "idor": 3, "xss": 2, "header": 1}


def norm_class(value: str) -> str:
    v = (value or "").strip().lower().replace("-", "_").replace(" ", "_")
    return CLASS_MAP.get(v, v or "unknown")


def host_of(value: str) -> str:
    if not value:
        return ""
    if "://" not in value:
        value = "http://" + value
    try:
        return (urllib.parse.urlsplit(value).hostname or "").lower()
    except ValueError:
        return ""


def norm_path(value: str) -> str:
    if not value:
        return "/"
    if "://" in value:
        p = urllib.parse.urlsplit(value).path or "/"
    else:
        p = value.split("?")[0]
        p = "/" + p.lstrip("/")
    return re.sub(r"/\d+(?=/|$)", "/{id}", p.rstrip("/") or "/")


def _origin(finding: dict) -> dict:
    """Ambil (host, path, param) dari bentuk apa pun yang dikenal."""
    taint = finding.get("file")
    target = finding.get("target") or finding.get("host") or finding.get("url") or ""
    path = finding.get("path") or finding.get("route") or finding.get("endpoint") or ""
    if taint and not target:
        return {"host": str(taint), "path": norm_path(path or str(finding.get("sink") or "/")),
                "param": finding.get("param") or ""}
    return {"host": host_of(target) or (target if target else ""),
            "path": norm_path(path or target), "param": finding.get("param") or ""}


def normalize(finding: dict, tool: str) -> dict:
    cls = norm_class(str(finding.get("class") or finding.get("vuln_class")
                         or finding.get("type") or finding.get("cve") or ""))
    level = int(finding.get("proof_level") or finding.get("level") or 0)
    if not level and finding.get("confidence") == "high":
        level = 1  # bukti statis kuat tetap kandidat, bukan proof
    conf = finding.get("confidence") or ""
    o = _origin(finding)
    evidence = []
    for key in ("chain", "evidence", "out", "reason", "verdict"):
        v = finding.get(key)
        if v:
            evidence.append(v if isinstance(v, str) else json.dumps(v)[:600])
    if finding.get("fixed_at"):
        evidence.append(f"fixed_at={finding['fixed_at']}")
    return {
        "tool": tool, "cve": finding.get("cve") or finding.get("id") or "",
        "host": o["host"], "path": o["path"], "param": o["param"], "class": cls,
        "level": level, "oob": bool(finding.get("oob") or finding.get("oob_confirmed")
                                     or "oob-confirmed" in str(finding.get("status", ""))),
        "static": 1 if conf == "high" else 0,
        "severity": SEVERITY.get(cls, 1),
        "evidence": evidence,
    }


def key_of(f: dict) -> tuple:
    return (f["host"], f["path"], f["param"], f["class"])


def reconcile(items: list[dict]) -> dict:
    groups: dict[tuple, dict] = {}
    for it in items:
        k = key_of(it)
        g = groups.setdefault(k, {"host": it["host"], "path": it["path"], "param": it["param"],
                                  "class": it["class"], "level": 0, "oob": False,
                                  "sources": [], "cves": [], "evidence": [], "static": 0,
                                  "severity": it["severity"]})
        g["level"] = max(g["level"], it["level"])
        g["oob"] = g["oob"] or it["oob"]
        g["static"] = max(g["static"], it["static"])
        g["severity"] = max(g["severity"], it["severity"])
        if it["tool"] not in g["sources"]:
            g["sources"].append(it["tool"])
        if it["cve"] and it["cve"] not in g["cves"]:
            g["cves"].append(it["cve"])
        for e in it["evidence"][:2]:
            if e not in g["evidence"]:
                g["evidence"].append(e)

    queue = []
    for g in groups.values():
        level = max(g["level"], 2 if g["oob"] else 0)
        status = "confirmed" if level >= 2 else ("candidate" if level == 1 else "rejected")
        score = level * 10 + g["static"] + len(g["sources"]) + g["severity"]
        queue.append({**g, "level": level, "status": status, "score": score})
    queue.sort(key=lambda g: (-g["score"], g["host"], g["path"]))

    return {
        "input": len(items),
        "groups": len(queue),
        "merged": len(items) - len(queue),
        "by_status": {s: sum(1 for q in queue if q["status"] == s) for s in ("confirmed", "candidate", "rejected")},
        "queue": queue,
    }


def load(paths: list[str]) -> list[dict]:
    out: list[dict] = []
    for p in paths:
        data = json.loads(Path(p).read_text())
        tool = Path(p).stem.split("-")[0]
        if isinstance(data, dict) and "chains" in data:          # taint
            out += [normalize(c, "taint") for c in data["chains"]]
        elif isinstance(data, dict) and "candidates" in data:    # cve_fit
            out += [normalize(c, "cve_fit") for c in data["candidates"]]
        elif isinstance(data, list):                             # auto_chain
            out += [normalize(x, "auto_chain") for x in data if isinstance(x, dict)]
        elif isinstance(data, dict) and "queue" in data:         # hasil reconcile sebelumnya
            out += data["queue"]
        elif isinstance(data, dict):
            out.append(normalize(data, tool))
        else:
            raise ValueError(f"format tidak dikenal: {p}")
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("files", nargs="+")
    ap.add_argument("--out", default="")
    ap.add_argument("--min-status", default="candidate", choices=["confirmed", "candidate", "rejected"])
    args = ap.parse_args(argv)
    rep = reconcile(load(args.files))
    keep = {"confirmed": 0, "candidate": 1, "rejected": 2}[args.min_status]
    rep["queue"] = [q for q in rep["queue"] if {"confirmed": 0, "candidate": 1, "rejected": 2}[q["status"]] <= keep]
    if args.out:
        Path(args.out).write_text(json.dumps(rep, indent=1))
    print(json.dumps({k: rep[k] for k in ("input", "groups", "merged", "by_status")}, indent=1))
    for q in rep["queue"][:15]:
        print(f"  {q['score']:>3} [{q['status']}] {q['class']:<14} {q['host']}{q['path']} param={q['param'] or '-'} src={','.join(q['sources'])}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
