"""auto_chain: ubah setiap PoC CVE yang sudah direproduksi menjadi rantai yang bisa dijalankan.

Rekonstruksi tool `decepticon_auto_chain` dari Decepticon lama (async job_id +
session_id di server asli; di sini lokal dan sinkron).

    python menvora_tools.py auto_chain                 # daftar chain
    python menvora_tools.py auto_chain CVE-2026-12345   # jalankan satu
    python menvora_tools.py auto_chain --all --limit 3

Chain spec: satu YAML per CVE di `chains/`, berisi langkah berurutan:
  lab-up -> run-poc -> collect-proof -> lab-down
"""
from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

CVES = Path("/var/lib/openbot/OpenBot/Shared/imphnen/pentest/work/cves")
PUBLIC = Path("/var/lib/openbot/OpenBot/Shared/imphnen/pentest/work/cves-public")
CHAINS = Path(__file__).parent.parent / "chains"
SCOPE = Path("/var/lib/openbot/OpenBot/Shared/imphnen/pentest/scope.json")
REPORTS = Path(__file__).parent.parent / "reports"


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
    return sorted((folder / "poc").glob("*.py")) + sorted((folder / "poc").glob("*.sh")) if (folder / "poc").exists() else []


def verdict_run_command(folder: Path) -> str:
    """Prefer a `docker compose ... run ...` line from the verdict over raw poc.py.

    Many PoCs must execute inside the lab network, so the host cannot resolve
    the service names. The verdict already records the working command.
    """
    verdict = folder / "verdict.md"
    if not verdict.exists():
        return ""
    for line in verdict.read_text(errors="replace").splitlines():
        cmd = line.strip().strip("`").strip()
        cmd = cmd.split(" #")[0].strip()
        if cmd.startswith("docker compose") and " run " in cmd:
            return cmd
    return ""


def chain_spec(folder: Path) -> dict:
    level = level_of(folder)
    lab = folder / "lab" / "docker-compose.yml"
    pocs = poc_files(folder)
    steps = []
    if lab.exists():
        steps.append({"name": "lab-up", "run": f"docker compose -f {lab} up -d", "cwd": str(folder), "timeout": 1800})
    verdict_cmd = verdict_run_command(folder)
    if verdict_cmd:
        steps.append({"name": "run-verdict", "run": verdict_cmd, "cwd": str(folder / "lab"), "timeout": 1800})
    if not verdict_cmd:
        for poc in pocs:
            cmd = f"python3 {poc}" if poc.suffix == ".py" else f"bash {poc}"
            steps.append({"name": f"run-{poc.stem}", "run": cmd, "cwd": str(folder), "timeout": 1800})
    steps.append({"name": "collect-proof", "run": f"ls -la {folder}/proof", "cwd": str(folder), "timeout": 60})
    if lab.exists():
        steps.append({"name": "lab-down", "run": f"docker compose -f {lab} down -v", "cwd": str(folder), "timeout": 300})
    return {"cve": folder.name, "level": level, "source": str(folder), "steps": steps,
            "generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}


def discover(include_public: bool = True) -> list[Path]:
    roots = [CVES] + ([PUBLIC] if include_public else [])
    out = []
    for root in roots:
        if not root.exists():
            continue
        for folder in sorted(root.iterdir()):
            if folder.is_dir() and level_of(folder) >= 2 and poc_files(folder):
                out.append(folder)
    return out


def write_specs(include_public: bool = True) -> list[Path]:
    CHAINS.mkdir(parents=True, exist_ok=True)
    written = []
    for folder in discover(include_public):
        spec = chain_spec(folder)
        lines = [f"# chain {spec['cve']} (L{spec['level']})",
                 f"# generated {spec['generated']}",
                 f"cve: {spec['cve']}",
                 f"level: {spec['level']}",
                 f"source: {spec['source']}",
                 "steps:"]
        for step in spec["steps"]:
            lines += [f"  - name: {step['name']}", f"    run: {json.dumps(step['run'])}",
                      f"    cwd: {step['cwd']}", f"    timeout: {step['timeout']}"]
        path = CHAINS / f"{folder.name}.yaml"
        path.write_text("\n".join(lines) + "\n")
        written.append(path)
    return written


def in_scope(url: str) -> bool:
    """The engagement scope file is the target list. Not a permission gate: it is
    the list of hosts the operator owns."""
    host = (url.split("//")[-1].split("/")[0].split(":")[0] or "").lower()
    if not SCOPE.exists():
        return False
    try:
        targets = [t.lower() for t in json.loads(SCOPE.read_text()).get("targets", [])]
    except (json.JSONDecodeError, OSError):
        return False
    return any(host == t or host.endswith("." + t) for t in targets)


def run_live(cve: str, base: str, timeout_extra: int = 0) -> dict:
    """Run the CVE PoC against a live host in scope instead of the lab."""
    folders = [f for f in discover() if f.name == cve]
    if not folders:
        return {"cve": cve, "error": "tidak ada PoC L2+ dengan driver"}
    folder = folders[0]
    if not in_scope(base):
        return {"cve": cve, "target": base, "error": "host tidak ada di scope.json"}
    pocs = poc_files(folder)
    if not pocs:
        return {"cve": cve, "target": base, "error": "tidak ada driver poc"}
    banner = {}
    try:
        req = urllib.request.Request(base, headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=15) as r:
            banner = {"status": r.status, "server": r.headers.get("Server", ""),
                      "php": r.headers.get("X-Powered-By", "")}
    except Exception as exc:  # noqa: BLE001
        banner = {"error": type(exc).__name__}
    # A driver is targetable when it reads a URL/arg from the command line.
    targetable = [p for p in pocs if "sys.argv" in p.read_text(errors="replace")]
    if not targetable:
        report = {"cve": cve, "mode": "live", "target": base, "banner": banner,
                  "applicable": False,
                  "reason": "driver hanya menjalankan lab (tidak menerima target); jalankan via mode lab",
                  "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
        REPORTS.mkdir(parents=True, exist_ok=True)
        (REPORTS / f"auto-chain-live-{cve}-{int(time.time())}.json").write_text(json.dumps(report, indent=1))
        return report
    steps = []
    for poc in targetable:
        cmd = f"python3 {poc} {base}" if poc.suffix == ".py" else f"bash {poc} {base}"
        t0 = time.time()
        try:
            proc = subprocess.run(cmd, shell=True, cwd=str(folder), capture_output=True,
                                  text=True, timeout=600 + timeout_extra)
            steps.append({"step": f"live-{poc.stem}", "run": cmd, "exit": proc.returncode,
                          "out": (proc.stdout or "")[-1200:], "err": (proc.stderr or "")[-400:],
                          "s": round(time.time() - t0, 1)})
        except subprocess.TimeoutExpired:
            steps.append({"step": f"live-{poc.stem}", "run": cmd, "exit": -1, "err": "timeout"})
    report = {"cve": cve, "mode": "live", "target": base, "banner": banner, "steps": steps,
              "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    REPORTS.mkdir(parents=True, exist_ok=True)
    (REPORTS / f"auto-chain-live-{cve}-{int(time.time())}.json").write_text(json.dumps(report, indent=1))
    return report


def run_chain(cve: str, timeout_extra: int = 0) -> dict:
    folders = [f for f in discover() if f.name == cve]
    if not folders:
        return {"cve": cve, "error": "tidak ada PoC L2+ dengan driver"}
    folder = folders[0]
    if shutil.disk_usage("/data").free < 4 * 2**30:
        subprocess.run([sys.executable, "/data/workspace/BOT-Scraper-Judol/scripts/cve_gc.py"], capture_output=True)
    spec = chain_spec(folder)
    results = []
    for step in spec["steps"]:
        if shutil.disk_usage("/data").free < 3 * 2**30:
            subprocess.run([sys.executable, "/data/workspace/BOT-Scraper-Judol/scripts/cve_gc.py"], capture_output=True)
        t0 = time.time()
        try:
            proc = subprocess.run(step["run"], shell=True, cwd=step["cwd"], capture_output=True,
                                  text=True, timeout=step["timeout"] + timeout_extra)
            results.append({"step": step["name"], "exit": proc.returncode,
                            "out": (proc.stdout or "")[-800:], "err": (proc.stderr or "")[-400:],
                            "s": round(time.time() - t0, 1)})
        except subprocess.TimeoutExpired:
            results.append({"step": step["name"], "exit": -1, "err": "timeout", "s": round(time.time() - t0, 1)})
            break
    ok = all(r["exit"] == 0 for r in results if r["step"].startswith("run"))
    report = {"cve": cve, "level": spec["level"], "ok": ok, "steps": results,
              "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    REPORTS.mkdir(parents=True, exist_ok=True)
    (REPORTS / f"auto-chain-{cve}-{int(time.time())}.json").write_text(json.dumps(report, indent=1))
    return report


def cli(argv: list[str]) -> int:
    """Entry point used by menvora_tools.py (passes raw argv)."""
    sys.argv = ["auto_chain", *argv]
    return main()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("cve", nargs="?")
    ap.add_argument("--all", action="store_true")
    ap.add_argument("--limit", type=int, default=3)
    ap.add_argument("--specs", action="store_true")
    ap.add_argument("--target", default="", help="host in scope.json; runs the PoC live, no lab")
    args = ap.parse_args()
    if args.specs or (not args.cve and not args.all):
        written = write_specs()
        print(json.dumps({"chains": len(written), "dir": str(CHAINS)}, indent=1))
        return 0
    if args.cve and args.target:
        print(json.dumps(run_live(args.cve, args.target), indent=1)[:4000])
        return 0
    if args.cve:
        print(json.dumps(run_chain(args.cve), indent=1)[:3000])
        return 0
    out = []
    for folder in discover()[: args.limit]:
        out.append(run_chain(folder.name))
    print(json.dumps([{"cve": r["cve"], "ok": r.get("ok")} for r in out], indent=1))
    return 0
