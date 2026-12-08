"""taint: source -> propagasi -> sink (call-chain) untuk kode target.

Bahasa:
  Python (ast)        presisi tinggi, termasuk ringkasan fungsi dan propagasi
                      antar-fungsi satu modul.
  PHP (line-based)    fokus Laravel/legacy PHP: $_GET/$_POST/$request->input ->
                      whereRaw/exec/include/unserialize/...
  JS/TS (line-based)  req.query/req.body -> eval/exec/innerHTML/db.query

Output: daftar chain, masing-masing berisi sumber, langkah propagasi, sink, dan
tingkat keyakinan. Bukan pengganti semgrep; ini jalur bukti yang bisa dibaca
manusia dan langsung dipakai untuk memilih target exploit.

    python menvora_tools.py taint /path/ke/app
    python menvora_tools.py taint /path/ke/file.php --json
"""
from __future__ import annotations

import argparse
import ast
import json
import re
from pathlib import Path

PY_SUFFIX = {".py"}
PHP_SUFFIX = {".php", ".phtml", ".inc"}
JS_SUFFIX = {".js", ".ts", ".jsx", ".tsx", ".mjs"}

# Python -------------------------------------------------------------------
PY_SOURCES = {
    "input", "sys.argv", "os.environ", "request.args", "request.form", "request.json",
    "request.values", "request.data", "request.cookies", "request.headers", "request.files",
    "request.get_json", "request.get_data", "flask.request.args", "flask.request.form",
    "Query", "Body", "Path", "Header", "Cookie", "File",
}
PY_SINKS = {
    "exec": "rce", "eval": "rce", "os.system": "rce", "os.popen": "rce",
    "subprocess.run": "rce", "subprocess.call": "rce", "subprocess.Popen": "rce",
    "pickle.loads": "deserialization", "yaml.load": "deserialization",
    "marshal.loads": "deserialization",
    "open": "file", "send_file": "file", "Path.read_text": "file",
    "cursor.execute": "sqli", "execute": "sqli", "executemany": "sqli",
    "requests.get": "ssrf", "requests.post": "ssrf", "urllib.request.urlopen": "ssrf",
    "render_template_string": "ssti", "jinja2.Template": "ssti",
}
PY_ROUTE = re.compile(r"(route|get|post|put|delete|patch|api_)", re.I)


def _dotted(node: ast.AST) -> str:
    """Nama bertitik untuk Call/Attribute/Name: request.args.get -> 'request.args.get'."""
    parts: list[str] = []
    cur = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
    return ".".join(reversed(parts))


def _match(name: str, table) -> str | None:
    """Cocokkan nama bertitik ke tabel source/sink, suffix terpanjang menang."""
    best = None
    for key in table:
        if name == key or name.endswith("." + key) or name.startswith(key + "."):
            if best is None or len(key) > len(best):
                best = key
    return best


class _Fn:
    def __init__(self, node: ast.AST, name: str) -> None:
        self.node = node
        self.name = name
        self.param_sinks: dict[str, dict] = {}   # param -> sink info
        self.param_returns: set[str] = set()
        self.sources: list[dict] = []            # chain dari source di dalam fungsi


def _scan_fn(fn: _Fn, file: Path, call_summaries: dict[str, _Fn]) -> list[dict]:
    """Satu pass linear atas body: origin per variabel, sink per call."""
    args = [a.arg for a in fn.node.args.args] if isinstance(fn.node, (ast.FunctionDef, ast.AsyncFunctionDef)) else []
    env: dict[str, set[tuple]] = {}
    origins: dict[tuple, dict] = {}
    chains: list[dict] = []

    def taint(node: ast.AST | None) -> set[tuple]:
        if node is None:
            return set()
        if isinstance(node, ast.Name):
            return set(env.get(node.id, set()))
        if isinstance(node, (ast.Attribute, ast.Subscript)):
            base = taint(getattr(node, "value", None))
            if isinstance(node, ast.Subscript):
                base |= taint(node.slice)
            return base
        if isinstance(node, ast.BinOp):
            return taint(node.left) | taint(node.right)
        if isinstance(node, ast.JoinedStr):
            out: set[tuple] = set()
            for v in node.values:
                out |= taint(v)
            return out
        if isinstance(node, ast.FormattedValue):
            return taint(node.value)
        if isinstance(node, ast.Call):
            name = _dotted(node.func)
            out = taint(node.func)
            for a in node.args:
                out |= taint(a)
            for kw in node.keywords:
                out |= taint(kw.value)
            src = _match(name, PY_SOURCES)
            if src:
                key = (str(file), node.lineno, name)
                origins.setdefault(key, {"file": str(file), "line": node.lineno,
                                         "kind": "source", "label": name})
                out.add(key)
            return out
        if isinstance(node, ast.Lambda):
            return set()
        out = set()
        for child in ast.iter_child_nodes(node):
            out |= taint(child)
        return out

    def record(sink_name: str, cls: str, line: int, marks: set[tuple], call: ast.Call) -> None:
        if not marks:
            return
        src = [origins[m] for m in marks if m in origins]
        if not src:
            return
        chains.append({
            "file": str(file), "line": line, "sink": sink_name, "class": cls,
            "source": src[0], "sources": src,
            "chain": [f"{s['label']} @ {s['file']}:{s['line']}" for s in src] + [f"{sink_name} @ {file}:{line}"],
            "confidence": "high", "engine": "python-ast",
        })

    def handle(node: ast.AST) -> None:
        if isinstance(node, ast.Assign):
            marks = taint(node.value)
            for target in node.targets:
                if isinstance(target, ast.Name):
                    env.setdefault(target.id, set()).update(marks)
                elif isinstance(target, ast.Subscript):
                    handle(target.value)
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            if isinstance(node.target, ast.Name):
                env.setdefault(node.target.id, set()).update(taint(node.value))
        elif isinstance(node, ast.AugAssign):
            if isinstance(node.target, ast.Name):
                env.setdefault(node.target.id, set()).update(taint(node.value))
        elif isinstance(node, ast.Call):
            for a in node.args:
                handle(a)
            for kw in node.keywords:
                handle(kw.value)
            name = _dotted(node.func)
            sink = _match(name, PY_SINKS)
            if sink:
                marks: set[tuple] = set()
                for a in node.args:
                    marks |= taint(a)
                for kw in node.keywords:
                    marks |= taint(kw.value)
                record(name, PY_SINKS[sink], node.lineno, marks, node)
            # propagasi antar-fungsi: argumen tainted ke fungsi lokal yang punya sink di param
            callee = call_summaries.get(name.rsplit(".", 1)[-1])
            if callee:
                for i, a in enumerate(node.args):
                    marks = taint(a)
                    hit = callee.param_sinks.get(str(i))
                    if marks and hit:
                        src = [origins[m] for m in marks if m in origins]
                        if src:
                            chains.append({
                                "file": str(file), "line": node.lineno, "sink": hit["sink"],
                                "class": hit["class"], "source": src[0], "sources": src,
                                "chain": [f"{s['label']} @ {s['file']}:{s['line']}" for s in src]
                                + [f"call {name}() @ {file}:{node.lineno}"]
                                + [f"{hit['sink']} @ {hit['file']}:{hit['line']}"],
                                "confidence": "medium", "engine": "python-ast-interproc",
                            })
        elif isinstance(node, ast.Return):
            marks = taint(node.value)
            for p in args:
                if env.get(p) and (marks & env[p]):
                    fn.param_returns.add(p)
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            handle(child)

    # parameter fungsi web handler = source
    decorated = any(_match(_dotted(d) if isinstance(d, ast.Call) else getattr(d, "id", ""), PY_ROUTE)
                    for d in getattr(fn.node, "decorator_list", []))
    for a in args:
        key = (str(file), fn.node.lineno, f"param:{a}")
        # parameter selalu simbolik; di handler web dia juga source
        origins[key] = {"file": str(file), "line": fn.node.lineno,
                        "kind": "source" if (decorated or fn.name.startswith("handle")) else "param",
                        "label": f"param:{a}"}
        env[a] = {key}

    for stmt in fn.node.body:
        handle(stmt)
    # ringkasan: parameter mana yang mencapai sink (dipakai call site)
    for c in list(chains):
        for src in c["sources"]:
            if src["label"].startswith("param:"):
                pname = src["label"].split(":", 1)[1]
                if pname in args:
                    fn.param_sinks[str(args.index(pname))] = {
                        "sink": c["sink"], "class": c["class"], "file": c["file"], "line": c["line"]}
    # chain yang sumbernya cuma parameter simbolik bukan temuan
    return [c for c in chains if any(src["kind"] == "source" for src in c["sources"])]


def scan_python(file: Path) -> list[dict]:
    tree = ast.parse(file.read_text(errors="replace"), filename=str(file))
    summaries: dict[str, _Fn] = {}
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            summaries[node.name] = _Fn(node, node.name)
    chains: list[dict] = []
    for fn in summaries.values():
        chains += _scan_fn(fn, file, summaries)
    return chains


# PHP / JS -----------------------------------------------------------------
PHP_SOURCE = re.compile(r"\$_(GET|POST|REQUEST|COOKIE|SERVER|FILES)\b|->input\(|->get\(|request\(\)|->all\(|php://input", re.I)
PHP_SINK = [
    (re.compile(r"whereRaw|selectRaw|orderByRaw|havingRaw|DB::raw|->query\(|mysqli_query|mysql_query|->exec\(", re.I), "sqli"),
    (re.compile(r"\b(exec|shell_exec|system|passthru|popen|proc_open)\s*\(", re.I), "rce"),
    (re.compile(r"\beval\s*\(|assert\s*\(", re.I), "rce"),
    (re.compile(r"\b(unserialize|yaml_parse|igbinary_unserialize)\s*\(", re.I), "deserialization"),
    (re.compile(r"\binclude(_once)?\s*\(|\brequire(_once)?\s*\(|file_get_contents\s*\(|fopen\s*\(", re.I), "file"),
    (re.compile(r"curl_init\s*\(|->withUrl\(|Http::get\s*\(", re.I), "ssrf"),
    (re.compile(r"\bheader\s*\(|->redirect\(", re.I), "header"),
    (re.compile(r"\becho\b|print\s*\(|\{\{.*\}\}", re.I), "xss"),
]
JS_SOURCE = re.compile(r"\breq\.(query|body|params|headers|cookies)|\blocation\.(search|hash|href)|\bdocument\.(URL|referrer)", re.I)
JS_SINK = [
    (re.compile(r"\beval\s*\(|new Function\s*\(", re.I), "rce"),
    (re.compile(r"child_process|execSync|exec\s*\(", re.I), "rce"),
    (re.compile(r"\.innerHTML\s*=|dangerouslySetInnerHTML|document\.write", re.I), "xss"),
    (re.compile(r"\.query\s*\(|\.raw\s*\(|\.exec\s*\(", re.I), "sqli"),
    (re.compile(r"\bfetch\s*\(|axios\.(get|post)", re.I), "ssrf"),
    (re.compile(r"fs\.(readFile|writeFile)|path\.join", re.I), "file"),
]


def scan_lines(file: Path, lang: str) -> list[dict]:
    src_re = PHP_SOURCE if lang == "php" else JS_SOURCE
    sink_re = PHP_SINK if lang == "php" else JS_SINK
    var_re = re.compile(r"\$(\w+)\s*=" if lang == "php" else r"(?:const|let|var)\s+(\w+)\s*=")
    tainted: dict[str, dict] = {}
    chains: list[dict] = []
    for no, line in enumerate(file.read_text(errors="replace").splitlines(), 1):
        origin = None
        if src_re.search(line):
            origin = {"file": str(file), "line": no, "kind": "source",
                      "label": (src_re.search(line).group(0) or "source")[:40]}
        m = var_re.search(line)
        if m:
            name = m.group(1)
            if origin:
                tainted[name] = origin
            else:
                for v, o in tainted.items():
                    if re.search(rf"\b{re.escape(v)}\b", line):
                        tainted[name] = o
                        break
        for rx, cls in sink_re:
            if not rx.search(line):
                continue
            hits = [o for v, o in tainted.items() if re.search(rf"\b{re.escape(v)}\b", line)]
            if origin:
                hits.append(origin)
            if not hits:
                continue
            if cls == "xss" and lang == "php" and not re.search(r"\$_(GET|POST|REQUEST)", line + " " + " ".join(tainted)):
                continue
            chains.append({
                "file": str(file), "line": no, "sink": rx.pattern[:30], "class": cls,
                "source": hits[0], "sources": hits,
                "chain": [f"{o['label']} @ {o['file']}:{o['line']}" for o in hits]
                + [f"{cls} sink @ {file}:{no}"],
                "confidence": "medium", "engine": f"{lang}-lines",
            })
    # dedupe per (line, class)
    seen, out = set(), []
    for c in chains:
        k = (c["line"], c["class"])
        if k not in seen:
            seen.add(k)
            out.append(c)
    return out


def scan(root: Path) -> dict:
    files = [root] if root.is_file() else sorted(
        p for p in root.rglob("*") if p.is_file() and p.suffix.lower() in PY_SUFFIX | PHP_SUFFIX | JS_SUFFIX
        and ".git" not in p.parts and "vendor" not in p.parts and "node_modules" not in p.parts)
    chains: list[dict] = []
    errors: list[dict] = []
    for f in files:
        try:
            if f.suffix in PY_SUFFIX:
                chains += scan_python(f)
            elif f.suffix in PHP_SUFFIX:
                chains += scan_lines(f, "php")
            else:
                chains += scan_lines(f, "js")
        except Exception as exc:  # noqa: BLE001
            errors.append({"file": str(f), "error": f"{type(exc).__name__}: {exc}"})
    chains.sort(key=lambda c: (c["class"], c["file"], c["line"]))
    return {"root": str(root), "files": len(files), "chains": chains, "errors": errors,
            "summary": {cls: sum(1 for c in chains if c["class"] == cls)
                        for cls in sorted({c["class"] for c in chains})}}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("path")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    rep = scan(Path(args.path))
    if args.json:
        print(json.dumps(rep, indent=1))
    else:
        print(f"files={rep['files']} chains={len(rep['chains'])} {rep['summary']}")
        for c in rep["chains"][:40]:
            print(f"  [{c['class']}] {c['chain'][0]} -> ... -> {c['chain'][-1]} ({c['confidence']})")
        for e in rep["errors"][:5]:
            print(f"  error {e['file']}: {e['error']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
