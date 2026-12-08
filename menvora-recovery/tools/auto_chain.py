"""auto_chain: jalankan PoC CVE yang SUDAH tervalidasi di lab, langsung ke target.

Lab tidak dipakai lagi di sini: validasi lab sudah selesai di percobaan awal.
Chain = cek target -> jalankan driver ke host -> simpan bukti.

    python menvora_tools.py auto_chain                 # daftar chain
    python menvora_tools.py auto_chain CVE-2026-1234    # ke semua host di scope.json
    python menvora_tools.py auto_chain CVE-2026-1234 --target https://host

Host yang boleh = isi `scope.json` (daftar aset operator), bukan gate izin.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

CVES = Path("/var/lib/openbot/OpenBot/Shared/imphnen/pentest/work/cves")
PUBLIC = Path("/var/lib/openbot/OpenBot/Shared/imphnen/pentest/work/cves-public")
SCOPE = Path("/var/lib/openbot/OpenBot/Shared/imphnen/pentest/scope.json")
REPORTS = Path(__file__).parent.parent / "reports"
CHAINS = Path(__file__).parent.parent / "chains"


def level_of(folder: Path) -> int:
    verdict = folder / "verdict.md"
    if not verdict.exists():
        return 0
    for line in verdict.read_text(errors="replace").splitlines():
        m = re.search(r"Level:\s*\**\s*L(\d)", line)
        if m:
            return int(m.group(1))
    return 0


def poc_files(folder: Path) -> list[Path]:
    d = folder / "poc"
    if not d.exists():
        return []
    return sorted(d.glob("*.py")) + sorted(d.glob("*.sh"))


def targetable(poc: Path) -> bool:
    """Driver dianggap targetable kalau membaca argumen/URL dari command line."""
    text = poc.read_text(errors="replace")
    return "sys.argv" in text or "$1" in text


def discover(include_public: bool = True) -> list[Path]:
    out = []
    for root in ([CVES] + ([PUBLIC] if include_public else [])):
        if not root.exists():
            continue
        for folder in sorted(root.iterdir()):
            if folder.is_dir() and level_of(folder) >= 2 and any(targetable(p) for p in poc_files(folder)):
                out.append(folder)
    return out


def scope_targets() -> list[str]:
    if not SCOPE.exists():
        return []
    try:
        return [t for t in json.loads(SCOPE.read_text()).get("targets", [])]
    except (json.JSONDecodeError, OSError):
        return []


def in_scope(url: str) -> bool:
    host = (url.split("//")[-1].split("/")[0].split(":")[0] or "").lower()
    return any(host == t.lower() or host.endswith("." + t.lower()) for t in scope_targets())


def banner(url: str) -> dict:
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=15) as r:
            return {"status": r.status, "server": r.headers.get("Server", ""),
                    "php": r.headers.get("X-Powered-By", "")}
    except Exception as exc:  # noqa: BLE001
        return {"error": type(exc).__name__}


def run_live(cve: str, base: str) -> dict:
    folders = [f for f in discover() if f.name == cve] or [d for d in _all_folders() if d.name == cve]
    if not folders:
        return {"cve": cve, "target": base, "error": "tidak ada driver PoC"}
    folder = folders[0]
    if not in_scope(base):
        return {"cve": cve, "target": base, "error": "host tidak ada di scope.json"}
    pocs = [p for p in poc_files(folder) if targetable(p)]
    if not pocs:
        return {"cve": cve, "target": base, "applicable": False,
                "reason": "driver hanya lab-orchestrator, tidak menerima target"}
    head = banner(base)
    steps = []
    for poc in pocs:
        cmd = f"python3 {poc} {base}" if poc.suffix == ".py" else f"bash {poc} {base}"
        t0 = time.time()
        try:
            proc = subprocess.run(cmd, shell=True, cwd=str(folder), capture_output=True, text=True, timeout=900)
            steps.append({"step": f"live-{poc.stem}", "run": cmd, "exit": proc.returncode,
                          "out": (proc.stdout or "")[-1500:], "err": (proc.stderr or "")[-500:],
                          "s": round(time.time() - t0, 1)})
        except subprocess.TimeoutExpired:
            steps.append({"step": f"live-{poc.stem}", "run": cmd, "exit": -1, "err": "timeout"})
    report = {"cve": cve, "mode": "live", "target": base, "banner": head, "steps": steps,
              "ok": all(s["exit"] == 0 for s in steps),
              "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    REPORTS.mkdir(parents=True, exist_ok=True)
    (REPORTS / f"auto-chain-{cve}-{int(time.time())}.json").write_text(json.dumps(report, indent=1))
    return report


def _all_folders() -> list[Path]:
    out = []
    for root in (CVES, PUBLIC):
        if root.exists():
            out += [d for d in root.iterdir() if d.is_dir()]
    return out


def write_specs() -> list[Path]:
    """Satu file per CVE: ringkasan driver + host scope. Tanpa langkah lab."""
    CHAINS.mkdir(parents=True, exist_ok=True)
    written = []
    for folder in _all_folders():
        if level_of(folder) < 2 or not poc_files(folder):
            continue
        spec = {"cve": folder.name, "level": level_of(folder),
                "drivers": [p.name for p in poc_files(folder)],
                "targetable": [p.name for p in poc_files(folder) if targetable(p)],
                "targets": scope_targets(),
                "mode": "live"}
        path = CHAINS / f"{folder.name}.json"
        path.write_text(json.dumps(spec, indent=1))
        written.append(path)
    return written


def cli(argv: list[str]) -> int:
    sys.argv = ["auto_chain", *argv]
    return main()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("cve", nargs="?")
    ap.add_argument("--target", default="")
    ap.add_argument("--all", action="store_true")
    ap.add_argument("--limit", type=int, default=5)
    ap.add_argument("--specs", action="store_true")
    args = ap.parse_args()

    if args.specs or (not args.cve and not args.all):
        written = write_specs()
        print(json.dumps({"chains": len(written), "dir": str(CHAINS),
                          "targets": scope_targets()}, indent=1))
        return 0

    if args.cve:
        targets = [args.target] if args.target else [f"https://{t}" for t in scope_targets()]
        out = [run_live(args.cve, t) for t in targets]
        print(json.dumps(out, indent=1)[:6000])
        return 0

    results = []
    for folder in discover()[: args.limit]:
        for t in (["https://" + x for x in scope_targets()] or [""]):
            if t:
                results.append(run_live(folder.name, t))
    print(json.dumps([{"cve": r["cve"], "target": r.get("target"),
                       "ok": r.get("ok"), "note": r.get("reason") or r.get("error")} for r in results], indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
