"""implant: build dan validasi PHP implant (payloads/php-implant).

Tool ini membungkus alur yang sudah diuji manual:
  build  -> kunci acak, obfuscation, semua varian + polyglot + loader
  lab    -> upload ketat, profil disable_functions/open_basedir, kanal,
            bypass LD_PRELOAD, self-destruct

    python menvora_tools.py implant build
    python menvora_tools.py implant lab
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent / "payloads" / "php-implant"


def build(key: str = "") -> dict:
    """Bangun implant; kunci lama bisa dipakai ulang dengan key=<64 hex>."""
    if not (ROOT / "build.py").exists():
        return {"error": f"template tidak ada: {ROOT}"}
    cmd = [sys.executable, str(ROOT / "build.py")] + (["--key", key] if key else [])
    proc = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=300)
    lines = (proc.stdout or "").splitlines()
    return {
        "exit": proc.returncode,
        "key": next((l.split(":", 1)[1].strip() for l in lines if l.startswith("kunci")), ""),
        "metrics": [l.strip() for l in lines if l.startswith(("signature", "keyword", "token"))],
        "files": sorted(p.name for p in ROOT.glob("decept.*")) + ["loader.php", "decept.png", "loader.png"],
        "err": (proc.stderr or "")[-400:],
    }


def lab(timeout: int = 300) -> dict:
    """Jalankan lab penuh (hostinger.ini + paranoid.ini); kembalikan PASS/FAIL."""
    script = ROOT / "lab" / "run_lab.sh"
    if not script.exists():
        return {"error": f"lab tidak ada: {script}"}
    proc = subprocess.run(["bash", str(script)], cwd=ROOT, capture_output=True, text=True,
                          timeout=timeout)
    lines = (proc.stdout or "").splitlines()
    fails = [l for l in lines if l.startswith("FAIL")]
    return {
        "exit": proc.returncode,
        "passed": sum(1 for l in lines if l.startswith("PASS")),
        "failed": len(fails),
        "failures": fails[:10],
        "tail": lines[-12:],
        "stderr": (proc.stderr or "")[-300:],
    }
