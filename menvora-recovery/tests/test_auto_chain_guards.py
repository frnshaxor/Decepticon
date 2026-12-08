"""Self-check penjaga false positive di auto_chain.assess().

Jalankan: python3 -m pytest -q tests/test_auto_chain_guards.py
atau langsung: python3 tests/test_auto_chain_guards.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import auto_chain as A  # noqa: E402

CASES = [
    # (output, level, confidence yang diizinkan, alasan)
    ("HTTP 200 OK\nall good", 0, {"low"}, "tanpa marker = bukan bukti"),
    ("ROWS=0 []\nno match, not vulnerable", 0, {"low"}, "penanda gagal membatalkan klaim"),
    ("secret found\nsome text", 2, {"low"}, "klaim L3 tanpa data konkret"),
    ("ROWS=3 ['1|alice|TOKEN-AAAA']", 3, {"high"}, "baris data konkret"),
    ("uid=1000(www-data) gid=1000", 4, {"high"}, "uid konkret"),
    ("Traceback (most recent call last)\nuid=0(root)", 4, {"medium", "high"},
     "data konkret menang atas traceback, keyakinan diturunkan"),
    ("Traceback (most recent call last)\nsecret", 0, {"low"}, "klaim tanpa data + error"),
]


def main() -> int:
    bad = 0
    for text, level, conf, why in CASES:
        got = A.assess(text, None, 0)
        ok = got["level"] == level and got["confidence"] in conf
        print(f"{'PASS' if ok else 'FAIL'} {why:55} -> L{got['level']} {got['confidence']}")
        bad += 0 if ok else 1
    print(f"\n{len(CASES) - bad}/{len(CASES)} lulus")
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
