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
LEDGER = REPORTS / "ledger.json"

# penanda di output driver -> level bukti (hanya eksplisit, tanpa tebakan)
LEVEL_MARKERS = [
    (4, (r"uid=\d+\(", r"uid=\d+\b", r"\broot:x:0:0", r"FLAG-[A-Z0-9]", r"shell acquired")),
    (3, (r"ROWS=\d+", r"rows?=\d+", r"secret", r"dump", r"ADMIN-FLAG")),
    (2, (r"/etc/passwd", r"stack trace", r"SQLSTATE", r"version", r"disclosure")),
]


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


def target_versions(base: str) -> dict:
    """Ambil versi runtime/framework target (reuse recon_deep)."""
    try:
        import recon_deep
    except ImportError:
        return {}
    home = recon_deep.fetch(base)
    return recon_deep.version_hunt(base, recon_deep.tech(home))


def preflight(item: dict, versions: dict) -> dict:
    """Apakah target masuk rentang versi CVE? Parsed dari deskripsi NVD.

    Deskripsi PHP memuat beberapa cabang, mis. "8.2.* before 8.2.31, 8.3.*
    before 8.3.31, 8.4.* before 8.4.21". Cabang yang cocok dengan versi target
    yang dipakai, bukan ceiling terbesar.
    """
    desc = (item.get("description") or "")
    product = (item.get("product") or "").lower()
    branches = re.findall(r"(\d+\.\d+)(?:\.\*|\.x)?[^.\n]{0,12}?before (\d+\.\d+(?:\.\d+)?)", desc)
    if not branches:
        return {"applicable": None, "reason": "rentang versi tidak terbaca dari deskripsi"}
    version = ""
    if "php" in product:
        version = versions.get("php_version", "")
    elif "laravel" in product:
        version = versions.get("laravel_version", "")
    if not version:
        return {"applicable": None, "reason": f"versi target untuk {product} tidak terdeteksi",
                "branches": branches}

    def parse(v):
        return tuple(int(x) for x in re.findall(r"\d+", v))

    tup = parse(version)
    mm = f"{tup[0]}.{tup[1]}" if len(tup) >= 2 else ""
    for prefix, ceiling in branches:
        if prefix == mm:
            ceil = parse(ceiling)
            t = tup + (0,) * (len(ceil) - len(tup))
            applies = t < ceil
            return {"applicable": applies, "target_version": version,
                    "branch": f"{prefix}.x", "fixed_at": ceiling,
                    "reason": ("target di bawah fix di cabang ini" if applies
                               else f"target {version} >= fix {ceiling} di cabang {prefix}.x")}
    return {"applicable": None, "reason": f"cabang {mm}.x tidak ada di rentang CVE",
            "branches": branches}


def classify(output: str) -> int:
    level = 0
    for lv, pats in LEVEL_MARKERS:
        if any(re.search(p, output) for p in pats):
            level = max(level, lv)
    return level


def ledger_key(cve: str, target: str) -> str:
    return f"{cve}|{target}"


def load_ledger() -> dict:
    return json.loads(LEDGER.read_text()) if LEDGER.exists() else {}


def save_ledger(data: dict) -> None:
    LEDGER.parent.mkdir(parents=True, exist_ok=True)
    LEDGER.write_text(json.dumps(data, indent=1, sort_keys=True))


def already_done(cve: str, target: str) -> int:
    entry = load_ledger().get(ledger_key(cve, target), {})
    if time.time() - entry.get("ts", 0) < 86400 and entry.get("level", 0) >= 2:
        return entry["level"]
    return 0


def record(cve: str, target: str, level: int) -> None:
    data = load_ledger()
    data[ledger_key(cve, target)] = {"ts": int(time.time()), "level": level}
    save_ledger(data)


def run_live(cve: str, base: str) -> dict:
    folders = [f for f in discover() if f.name == cve] or [d for d in _all_folders() if d.name == cve]
    if not folders:
        return {"cve": cve, "target": base, "error": "tidak ada driver PoC"}
    folder = folders[0]
    if not in_scope(base):
        return {"cve": cve, "target": base, "error": "host tidak ada di scope.json"}
    head = banner(base)
    item = {}
    try:
        import web_cve
        item = web_cve.lookup(cve)
    except ImportError:
        pass
    versions = target_versions(base) if item else {}
    pre = preflight(item, versions) if item else {"applicable": None, "reason": "CVE tidak ada di indeks"}
    if pre.get("applicable") is False:
        report = {"cve": cve, "mode": "live", "target": base, "banner": head,
                  "preflight": pre, "applicable": False, "ok": False,
                  "skipped": "target sudah di atas versi fix",
                  "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
        REPORTS.mkdir(parents=True, exist_ok=True)
        (REPORTS / f"auto-chain-{cve}-{int(time.time())}.json").write_text(json.dumps(report, indent=1))
        return report
    pocs = [p for p in poc_files(folder) if targetable(p)]
    if not pocs:
        return {"cve": cve, "target": base, "preflight": pre, "applicable": False,
                "reason": "driver hanya lab-orchestrator, tidak menerima target"}
    done = already_done(cve, base)
    if done:
        return {"cve": cve, "target": base, "preflight": pre, "skipped": f"sudah L{done} < 24 jam"}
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
    combined = "\n".join((st.get("out") or "") + (st.get("err") or "") for st in steps)
    level = classify(combined)
    record(cve, base, level)
    report = {"cve": cve, "mode": "live", "target": base, "banner": head, "preflight": pre,
              "proof_level": level, "steps": steps,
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
