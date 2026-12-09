"""Regresi: nama tool MCP tidak boleh menutupi module dengan nama yang sama.

Bug yang dicegah: `def recon_deep(...)` di dalam register_menvora_tools membuat
`recon_deep.run(...)` di body-nya memanggil fungsi itu sendiri, bukan module.
Uji ini men-stub module dan memastikan tool memakai stub, bukan dirinya sendiri.

Jalankan dengan venv yang punya mcp:
    /data/venvs/decepticon-mcp/bin/python tests/test_mcp_tools.py
"""
import asyncio
import sys
import types
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT.parent / "packages/decepticon/decepticon/mcp_server"))

from mcp.server.fastmcp import FastMCP  # noqa: E402

import tools_menvora  # noqa: E402

CASES = [
    ("waf_chain", {"url": "http://x"}, "waf_chain",
     {"run": lambda url: {"stub": "waf", "url": url}}, "stub"),
    ("auto_chain", {"cve": "CVE-1"}, "auto_chain",
     {"run_chain": lambda cve: {"stub": "chain", "cve": cve}, "write_specs": lambda: []}, "stub"),
    ("recon_deep", {"url": "http://x", "depth": 1}, "recon_deep",
     {"run": lambda url, depth: {"stub": "recon", "url": url, "depth": depth}}, "stub"),
]


def run_case(name: str, args: dict, module: str, attrs: dict, expect: str) -> tuple:
    stub = types.ModuleType(module)
    for key, value in attrs.items():
        setattr(stub, key, value)
    sys.modules[module] = stub
    mcp = FastMCP("test")
    tools_menvora.register_menvora_tools(mcp)
    result = asyncio.run(mcp.call_tool(name, args))
    text = " ".join(getattr(item, "text", "") for item in result)
    return (name, expect in text, text[:100])


def main() -> int:
    bad = 0
    for case in CASES:
        name, ok, text = run_case(*case)
        print(f"{'PASS' if ok else 'FAIL'} {name:12} {text}")
        bad += 0 if ok else 1
    print(f"\n{len(CASES) - bad}/{len(CASES)} lulus")
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
