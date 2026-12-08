"""web_cve_* tools, recovered from the lost Decepticon MCP.

Backed by the local 2026 CVE index harvested from NVD
(`knowledge/cve2026/index.json`, override with MENVORA_CVE_INDEX).

  web_cve_lookup(cve)          detail satu CVE
  web_cve_catalog(product)     daftar CVE
  web_cve_match(product, ver)   cocokkan fingerprint ke CVE
  web_cve_priority_matrix()    ranking
  web_cve_latest(n)            CVE terbaru
  web_cve_poc_template(cve)    skeleton PoC
  web_cve_chain_plan(cve)      rencana rantai
  web_cve_remediation(cve)     saran fix
"""
from __future__ import annotations

import json
import os
from pathlib import Path

INDEX = Path(os.environ.get(
    "MENVORA_CVE_INDEX",
    "/var/lib/openbot/OpenBot/Shared/imphnen/pentest/knowledge/cve2026/index.json",
))


def _load() -> list[dict]:
    return json.loads(INDEX.read_text()) if INDEX.exists() else []


def lookup(cve: str) -> dict:
    for item in _load():
        if item["id"].upper() == cve.upper():
            return item
    return {}


def catalog(product: str = "", limit: int = 50, min_score: float = 0) -> list[dict]:
    key = product.lower()
    rows = [i for i in _load() if i["score"] >= min_score and key in i["product"].lower() and key]
    if not product:
        rows = [i for i in _load() if i["score"] >= min_score]
    rows.sort(key=lambda i: (-i["score"], i["id"]))
    return rows[:limit]


def match(product: str, version: str = "") -> dict:
    """Fingerprint -> kandidat CVE. Version range must be checked against the advisory."""
    rows = catalog(product, limit=30)
    return {"product": product, "version": version,
            "candidates": [{"id": i["id"], "score": i["score"], "desc": i["description"][:180]} for i in rows],
            "note": "cocokkan versi manual dari deskripsi/CPE; jangan klaim tanpa bukti"}


def priority_matrix(limit: int = 20) -> list[dict]:
    rows = _load()
    rows.sort(key=lambda i: (-(i["score"] + (2 if i["pocs"] else 0)), i["id"]))
    return [{"id": i["id"], "score": i["score"], "product": i["product"],
             "poc": bool(i["pocs"])} for i in rows[:limit]]


def latest(n: int = 20) -> list[dict]:
    rows = sorted(_load(), key=lambda i: i.get("published", ""), reverse=True)
    return [{"id": i["id"], "published": i.get("published", ""), "score": i["score"],
             "product": i["product"]} for i in rows[:n]]


def poc_template(cve: str) -> str:
    item = lookup(cve) or {"product": "?", "description": ""}
    return f'''#!/usr/bin/env python3
"""{cve} - PoC skeleton
Produk: {item['product']}
Deskripsi: {item['description'][:200]}
"""
import sys, requests

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8080"

def main():
    s = requests.Session()
    # 1. fingerprint versi rentan (jangan asumsi)
    r = s.get(BASE + "/", timeout=10)
    print("banner:", r.status_code, r.headers.get("Server"), len(r.content))
    # 2. kirim payload ke sink
    payload = {{"input": "PAYLOAD"}}
    r = s.post(BASE + "/ENDPOINT", data=payload, timeout=10)
    print("resp:", r.status_code, len(r.content))
    # 3. bukti minimal L2: file terbaca / error SQL / dump baris
    print(r.text[:500])

if __name__ == "__main__":
    main()
'''


def chain_plan(cve: str) -> dict:
    item = lookup(cve)
    desc = (item.get("description") or "").lower()
    steps = []
    if "sql injection" in desc or "sqli" in desc:
        steps = ["konfirmasi injection (boolean/time)", "fingerprint DBMS", "dump skema dan baris",
                 "cari FILE privilege -> read/write file", "tulis webshell kalau privilege cukup"]
    elif "deserial" in desc:
        steps = ["temukan sink unserialize", "susun gadget chain dari classpath", "kirim payload",
                 "eksekusi perintah", "persistensi"]
    elif "code execution" in desc or "rce" in desc or "command" in desc:
        steps = ["temukan sink eksekusi", "uji command injection minimal (sleep)",
                 "naik ke eksekusi perintah", "reverse shell", "enumerasi internal"]
    elif "path traversal" in desc or "file" in desc:
        steps = ["uji traversal", "baca file kunci (/etc/passwd, .env)", "cari upload+include",
                 "eskalasi ke RCE"]
    elif "authentication" in desc or "bypass" in desc or "access" in desc:
        steps = ["petakan endpoint auth", "uji bypass (method/header/encoding)",
                 "ambil sesi", "akses resource lain (IDOR)", "eskalasi role"]
    else:
        steps = ["fingerprint versi rentan", "siapkan lab", "trigger sesuai advisory",
                 "ukur dampak", "escalate"]
    return {"cve": cve, "score": item.get("score"), "steps": steps}


def remediation(cve: str) -> dict:
    item = lookup(cve)
    desc = (item.get("description") or "").lower()
    if "sql" in desc:
        fix = "gunakan prepared statement; jangan gabungkan input ke query"
    elif "deserial" in desc:
        fix = "jangan deserialisasi input tak tepercaya; pakai allowlist class atau format aman (JSON)"
    elif "command" in desc:
        fix = "hindari shell; pakai exec dengan argumen terpisah dan validasi allowlist"
    elif "traversal" in desc or "path" in desc:
        fix = "normalisasi path, tolak '..', batasi ke direktori yang diizinkan"
    elif "authentication" in desc or "access" in desc:
        fix = "cek otorisasi di setiap objek (policy), jangan andalkan klien"
    else:
        fix = "update ke versi yang diperbaiki vendor; terapkan mitigasi dari advisory"
    return {"cve": cve, "product": item.get("product"), "remediation": fix,
            "refs": item.get("refs", [])[:5]}
