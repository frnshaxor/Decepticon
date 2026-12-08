#!/usr/bin/env python3
"""Token-level PHP obfuscator (tanpa eval, sintaks tetap valid).

Dipakai build.py. Teknik mengikuti praktik obfuscator PHP (mis. yakpro-po):
literal string di-encode, identifier diganti, komentar/whitespace dibuang.
Bedanya: tidak ada payload ter-encode + eval, jadi tidak ada signature
"encoded webshell" klasik.

Transformasi:
  1. nama fungsi yang dideklarasikan -> nama pendek acak
  2. semua variabel lokal (kecuali $this/$GLOBALS/superglobal) -> nama acak
  3. setiap panggilan `nama(` -> `("\\x6e\\x61...") (` (string hex, tetap callable)
  4. setiap literal string -> hex escape, dipecah bila panjang
  5. komentar dibuang, whitespace dirapatkan

Butuh binary php (token_get_all) saat build.
"""
from __future__ import annotations

import json
import re
import secrets
import string
import subprocess
import tempfile
from pathlib import Path

TOKENIZER = """<?php
$t = token_get_all(file_get_contents($argv[1]));
$out = [];
foreach ($t as $tok) {
    if (is_array($tok)) { $out[] = ['t' => token_name($tok[0]), 's' => $tok[1]]; }
    else { $out[] = ['t' => 'CHAR', 's' => $tok]; }
}
echo json_encode($out);
"""

SKIP_CALL_PREV = {"T_FUNCTION", "T_OBJECT_OPERATOR", "T_DOUBLE_COLON", "T_NEW", "T_CONST",
                 "T_EXTENDS", "T_IMPLEMENTS", "T_USE", "T_INSTANCEOF", "T_NS_SEPARATOR",
                 "T_CLASS", "T_INTERFACE", "T_TRAIT", "T_ENUM", "T_NAMESPACE"}
PROTECT_VARS = {"$this", "$GLOBALS", "$argv", "$argc"}
DROP = {"T_WHITESPACE", "T_COMMENT", "T_DOC_COMMENT"}


def tokenize(code: str) -> list[dict]:
    with tempfile.TemporaryDirectory() as d:
        src = Path(d) / "in.php"
        src.write_text(code)
        tk = Path(d) / "tok.php"
        tk.write_text(TOKENIZER)
        res = subprocess.run(["php", str(tk), str(src)], capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(f"tokenize gagal: {res.stderr[:300]}")
        return json.loads(res.stdout)


def rand_name(n: int = 5) -> str:
    first = secrets.choice(string.ascii_lowercase)
    rest = "".join(secrets.choice(string.ascii_lowercase + string.digits) for _ in range(n - 1))
    return first + rest


def decode_literal(text: str) -> str:
    """Nilai sebenarnya dari literal PHP (cukup untuk literal ASCII biasa)."""
    quote, body = text[0], text[1:-1]
    if quote == "'":
        return body.replace("\\\\", "\\").replace("\\'", "'")
    out = bytearray()
    i = 0
    simple = {"n": 10, "t": 9, "r": 13, "v": 11, "f": 12, "e": 27, "\\": 92, "$": 36, '"': 34}
    while i < len(body):
        ch = body[i]
        if ch == "\\" and i + 1 < len(body):
            nxt = body[i + 1]
            if nxt in simple:
                out.append(simple[nxt])
                i += 2
                continue
            if nxt == "x":
                m = re.match(r"[0-9A-Fa-f]{1,2}", body[i + 2:])
                if m:
                    out.append(int(m.group(0), 16))
                    i += 2 + len(m.group(0))
                    continue
            if nxt.isdigit():
                m = re.match(r"[0-7]{1,3}", body[i + 1:])
                if m:
                    out.append(int(m.group(0), 8) & 0xFF)
                    i += 1 + len(m.group(0))
                    continue
            out.append(ord(nxt))
            i += 2
            continue
        out.extend(ch.encode())
        i += 1
    return out.decode("latin-1")


def hex_literal(value: str, split: bool = True) -> str:
    raw = value.encode("latin-1")
    parts = [raw]
    if split and len(raw) > 24:
        cut = len(raw) // 2
        parts = [raw[:cut], raw[cut:]]
    return ".".join('"' + "".join(f"\\x{b:02x}" for b in part) + '"' for part in parts)


def obfuscate_php(code: str) -> tuple[str, dict]:
    toks = tokenize(code)
    stats = {"renamed_funcs": 0, "renamed_vars": 0, "wrapped_calls": 0, "encoded_strings": 0}

    # 1. rename deklarasi fungsi
    funcs: dict[str, str] = {}
    for i, t in enumerate(toks):
        if t["t"] == "T_FUNCTION":
            j = i + 1
            while j < len(toks) and toks[j]["t"] in ("T_WHITESPACE", "CHAR") and toks[j]["s"].strip() == "":
                j += 1
            if j < len(toks) and toks[j]["t"] == "T_STRING":
                old = toks[j]["s"]
                funcs[old] = "_" + rand_name(4)
                toks[j]["s"] = funcs[old]
                stats["renamed_funcs"] += 1

    # 2. rename variabel
    var_map: dict[str, str] = {}
    for t in toks:
        if t["t"] != "T_VARIABLE":
            continue
        name = t["s"]
        if name in PROTECT_VARS or name.startswith("$_"):
            continue
        if name not in var_map:
            var_map[name] = "$" + rand_name(5)
            stats["renamed_vars"] += 1
        t["s"] = var_map[name]

    # 3. bungkus panggilan fungsi jadi string hex yang callable
    for i, t in enumerate(toks):
        if t["t"] != "T_STRING":
            continue
        prev = next((toks[k]["t"] for k in range(i - 1, -1, -1) if toks[k]["t"] not in DROP), "")
        nxt = next((toks[k] for k in range(i + 1, len(toks)) if toks[k]["t"] not in DROP), None)
        if prev in SKIP_CALL_PREV or not nxt or nxt["s"] != "(":
            continue
        if t["s"].lower() in ("true", "false", "null", "array"):
            continue
        name = funcs.get(t["s"], t["s"])   # panggilan memakai nama hasil rename
        t["s"] = f"({hex_literal(name)})"
        stats["wrapped_calls"] += 1

    # 4. encode literal string
    for t in toks:
        if t["t"] == "T_CONSTANT_ENCAPSED_STRING":
            t["s"] = hex_literal(decode_literal(t["s"]))
            stats["encoded_strings"] += 1

    # 5. rakit ulang tanpa komentar/whitespace berlebih
    out: list[str] = []
    prev_text = ""
    for t in toks:
        if t["t"] in DROP:
            continue
        text = t["s"]
        if prev_text and re.search(r"[A-Za-z0-9_$]", prev_text[-1]) and re.search(r"[A-Za-z0-9_$]", text[:1]):
            out.append(" ")
        out.append(text)
        prev_text = text
    result = "".join(out)
    result = result.replace("<?php", "<?php ", 1)
    return result, stats


if __name__ == "__main__":
    import sys

    src = Path(sys.argv[1]).read_text()
    res, st = obfuscate_php(src)
    print(res[:2000])
    print("\n// stats:", st, file=sys.stderr)
