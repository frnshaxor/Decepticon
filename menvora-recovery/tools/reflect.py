"""reflect: ringkas output panjang dan kritik temuan sebelum masuk laporan.

Dua fungsi, dua masalah:
  summarize  output tool bisa puluhan ribu baris; yang penting cuma error,
             marker bukti, dan beberapa baris konteks. Ringkasan dibuat
             deterministik: tanpa model, bisa direproduksi.
  reflect    klaim "berhasil" sering tidak punya data. Penilaian memakai aturan
             yang sama dengan auto_chain.assess (marker konkret, penanda gagal,
             artefak) lalu menambahkan langkah berikutnya.

    python menvora_tools.py reflect --file out.txt
    python menvora_tools.py reflect --finding '{"out": "ROWS=0 []"}'
"""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
NOISE = re.compile(
    r"^\s*(\[?\+?\]?\s*)?(downloading|extracting|waiting|resolving|pulling|"
    r"\d+%|#\d+\s|progress|eta\b|sha256:)", re.I)
KEEP = re.compile(
    r"error|warn|fail|found|vuln|inject|exploit|payload|blocked|denied|"
    r"uid=\d+|gid=\d+|FLAG-|ROWS=\d+|SQLSTATE|/etc/passwd|stack trace|"
    r"secret|token|password|admin|cookie|session", re.I)


def summarize(text: str, budget: int = 4000) -> dict:
    """Kompres output tool: buang noise, gabung baris berulang, sisakan konteks."""
    lines = [ANSI.sub("", ln).rstrip() for ln in text.splitlines()]
    original = len("\n".join(lines))
    kept: list[str] = []
    seen: dict[str, int] = {}
    for ln in lines:
        if not ln.strip() or NOISE.search(ln):
            continue
        if ln in seen:
            seen[ln] += 1
            continue
        seen[ln] = 1
        kept.append(ln)
    # baris berulang ditulis sekali dengan hitungan
    expanded: list[str] = []
    for ln in kept:
        n = seen.get(ln, 1)
        expanded.append(ln if n == 1 else f"{ln}   (x{n})")
    important = [ln for ln in expanded if KEEP.search(ln)]
    rest = [ln for ln in expanded if not KEEP.search(ln)]
    head, tail = rest[:5], rest[-5:]
    ordered = list(dict.fromkeys(important + head + tail))
    out = "\n".join(ordered)
    if len(out) > budget:
        out = out[:budget] + f"\n... [dipotong, {len(ordered)} baris tersisa]"
    return {
        "summary": out,
        "original_chars": original,
        "summary_chars": len(out),
        "kept_lines": len(ordered),
        "dropped_lines": len(lines) - len(ordered),
        "ratios": round(len(out) / original, 3) if original else 0.0,
    }


def reflect(finding: dict | str) -> dict:
    """Nilai satu temuan: level bukti, keyakinan, alasan, dan langkah berikutnya."""
    if isinstance(finding, str):
        finding = {"out": finding}
    text = "\n".join(str(finding.get(k, "")) for k in
                     ("out", "err", "evidence", "chain", "verdict", "reason") if finding.get(k))
    base = _assess(text, finding)
    level = base["level"]
    if level >= 4:
        action = "bukti kontrol penuh: masuk laporan, lalu retest setelah fix"
    elif level == 3:
        action = "data bocor: kumpulkan artefak mentah dan masuk laporan"
    elif level == 2:
        action = "indikasi: tambah kontrol negatif atau OOB sebelum laporan"
    elif level == 1:
        action = "kandidat statis: jalankan PoC ke target untuk naikkan level"
    else:
        action = "tidak ada bukti: ulangi dengan baseline dan penanda konkret"
    return {**base, "next_action": action,
            "finding_id": finding.get("id") or finding.get("cve") or ""}


def _assess(text: str, finding: dict) -> dict:
    """Aturan bukti. Sama ketatnya dengan auto_chain.assess, tanpa jaringan."""
    try:
        from auto_chain import assess  # satu sumber aturan dengan chain runner
    except ImportError:
        assess = None
    if assess is not None:
        v = assess(text)
        return {"level": v["level"], "confidence": v["confidence"], "reasons": v["reasons"]}
    # fallback minimal kalau auto_chain tidak ada di path
    concrete = bool(re.search(r"uid=\d+\(|FLAG-[A-Z0-9]{3,}|ROWS=[1-9]\d*|SQLSTATE", text))
    failed = bool(re.search(r"Traceback|not vulnerable|ROWS=0|timeout", text))
    level = 4 if concrete else (0 if failed else (1 if "version" in text.lower() else 0))
    return {"level": level, "confidence": "high" if concrete else "low",
            "reasons": ["fallback: auto_chain tidak tersedia"]}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--file", default="")
    ap.add_argument("--finding", default="")
    ap.add_argument("--budget", type=int, default=4000)
    args = ap.parse_args(argv)
    if args.finding:
        print(json.dumps(reflect(json.loads(args.finding)), indent=1))
        return 0
    text = Path(args.file).read_text(errors="replace") if args.file else ""
    print(json.dumps(summarize(text, args.budget), indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
