"""Self-check untuk taint, reconcile, oob, dan reflect.

Jalankan: python3 tests/test_pipeline_tools.py
"""
import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import oob  # noqa: E402
import reconcile  # noqa: E402
import reflect  # noqa: E402
import taint  # noqa: E402

CASES = []


def case(fn):
    CASES.append(fn)
    return fn


@case
def taint_python_php_js() -> tuple:
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        (root / "a.py").write_text(
            "from flask import request\nimport os\n\n"
            "def run(cmd):\n    os.system(cmd)\n\n"
            "def handler():\n    q = request.args.get('q')\n    run(q)\n")
        (root / "b.php").write_text(
            "<?php\n$id = $_GET['id'];\n$sql = 'x' . $id;\nmysqli_query($c, $sql);\n")
        (root / "c.js").write_text("const q = req.query.q;\neval(q);\n")
        rep = taint.scan(root)
    classes = {c["class"] for c in rep["chains"]}
    inter = [c for c in rep["chains"] if c["engine"] == "python-ast-interproc"]
    return ("taint", bool(inter) and {"rce", "sqli"} <= classes,
            f"chains={len(rep['chains'])} classes={sorted(classes)} interproc={len(inter)}")


@case
def reconcile_merges_sources() -> tuple:
    items = [
        reconcile.normalize({"class": "sql_injection", "target": "https://h.example/x?id=1",
                             "param": "id", "confidence": "high", "chain": ["a"]}, "taint"),
        reconcile.normalize({"class": "sqli", "target": "https://h.example/x?id=1",
                             "param": "id", "proof_level": 3, "out": "ROWS=2 [1|a]"}, "auto_chain"),
        reconcile.normalize({"class": "xss", "target": "https://h.example/y",
                             "param": "q", "level": 1}, "scanner"),
    ]
    rep = reconcile.reconcile(items)
    sqli = [q for q in rep["queue"] if q["class"] == "sqli"][0]
    return ("reconcile", rep["merged"] == 1 and sqli["level"] == 3
            and sqli["status"] == "confirmed" and len(sqli["sources"]) == 2,
            f"groups={rep['groups']} merged={rep['merged']} sqli={sqli['status']}/L{sqli['level']}/{sqli['sources']}")


@case
def oob_callback_roundtrip() -> tuple:
    with tempfile.TemporaryDirectory() as d:
        oob.STORE = Path(d)
        oob.TOKENS = oob.STORE / "tokens.json"
        oob.EVENTS = oob.STORE / "events.jsonl"
        tok = oob.new_token("unit test")["token"]
        oob.record("GET", f"/{tok}/ssrf", "a=1", {"user-agent": "ua"}, "", "203.0.113.9")
        oob.record("POST", "/other", "", {}, "", "203.0.113.9")
        hit = oob.poll(tok)
    return ("oob", hit["confirmed"] and hit["hits"] == 1,
            f"hits={hit['hits']} confirmed={hit['confirmed']}")


@case
def reflect_rules() -> tuple:
    noisy = "\n".join(["downloading", "0%", "resolving"] + ["same"] * 30
                      + ["SQLSTATE[42S02] missing table", "uid=0(root) gid=0(root)"])
    s = reflect.summarize(noisy)
    ok_sum = s["summary_chars"] < s["original_chars"] and "SQLSTATE" in s["summary"] and "uid=0(root)" in s["summary"]
    lv = {t: reflect.reflect({"out": t})["level"] for t in
          ("ROWS=0 []\nnot vulnerable", "secret found", "ROWS=3 ['1|a|TOKEN-AA']", "uid=0(root)")}
    ok_lv = lv == {"ROWS=0 []\nnot vulnerable": 0, "secret found": 2,
                   "ROWS=3 ['1|a|TOKEN-AA']": 3, "uid=0(root)": 4}
    return ("reflect", ok_sum and ok_lv, f"ratio={s['ratios']} levels={lv}")


def main() -> int:
    bad = 0
    for fn in CASES:
        name, ok, detail = fn()
        print(f"{'PASS' if ok else 'FAIL'} {name:12} {detail}")
        bad += 0 if ok else 1
    print(f"\n{len(CASES) - bad}/{len(CASES)} lulus")
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
