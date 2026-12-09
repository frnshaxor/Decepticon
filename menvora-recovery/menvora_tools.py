#!/usr/bin/env python3
"""CLI for the recovered Decepticon custom tools.

    python menvora_tools.py waf_classify https://target
    python menvora_tools.py waf_origin target.com
    python menvora_tools.py web_cve_lookup CVE-2026-49261
    python menvora_tools.py web_cve_match mariadb
    python menvora_tools.py web_cve_priority_matrix 10
    python menvora_tools.py web_cve_poc_template CVE-2026-49261
    python menvora_tools.py appsec_discover https://target

Every tool returns JSON on stdout. These are the same names the old MCP used.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent / "tools"))
import appsec  # noqa: E402
import waf  # noqa: E402
import auto_chain  # noqa: E402
import recon_deep  # noqa: E402
import implant  # noqa: E402
import manual  # noqa: E402
import oob  # noqa: E402
import reconcile  # noqa: E402
import reflect  # noqa: E402
import taint  # noqa: E402
import waf_chain  # noqa: E402
import web_cve  # noqa: E402

TOOLS = {
    "waf_classify": lambda a: waf.classify(a[0]),
    "waf_origin": lambda a: waf.origin(a[0]),
    "waf_learn": lambda a: waf.learn(a[0], a[1], a[2] if len(a) > 2 else "sqli"),
    "waf_assess": lambda a: waf.assess(a[0], a[1].split(","), a[2] if len(a) > 2 else "sqli"),
    "waf_chain": lambda a: waf_chain.run(a[0]),
    "auto_chain": lambda a: auto_chain.cli(a),
    "recon_deep": lambda a: recon_deep.run(a[0], int(a[1]) if len(a) > 1 else 2),
    "cve_fit": lambda a: recon_deep.cve_fit(a[0]),
    "taint": lambda a: taint.main(a),
    "reconcile": lambda a: reconcile.main(a),
    "oob_token": lambda a: oob.main(["--note", a[0]] if a else []),
    "oob_poll": lambda a: oob.main(["--poll", a[0]]),
    "summary": lambda a: reflect.main(a),
    "manual": lambda a: manual.open_session(a[0], a[1] if len(a) > 1 else ""),
    "manual_tools": lambda a: manual.tools(),
    "implant": lambda a: implant.build(a[1]) if a and a[0] == "build" else implant.lab(),
    "implant_chain": lambda a: auto_chain.deploy_implant(a[0], a[1], a[2] if len(a) > 2 else "f"),
    "web_cve_lookup": lambda a: web_cve.lookup(a[0]),
    "web_cve_catalog": lambda a: web_cve.catalog(a[0] if a else "", int(a[1]) if len(a) > 1 else 50),
    "web_cve_match": lambda a: web_cve.match(a[0], a[1] if len(a) > 1 else ""),
    "web_cve_priority_matrix": lambda a: web_cve.priority_matrix(int(a[0]) if a else 20),
    "web_cve_latest": lambda a: web_cve.latest(int(a[0]) if a else 20),
    "web_cve_poc_template": lambda a: web_cve.poc_template(a[0]),
    "web_cve_chain_plan": lambda a: web_cve.chain_plan(a[0]),
    "web_cve_remediation": lambda a: web_cve.remediation(a[0]),
    "appsec_discover": lambda a: appsec.discover(a[0]),
    "appsec_session": lambda a: appsec.session(a[0], a[1], a[2]),
    "appsec_scan": lambda a: appsec.scan(a[0], a[1] if len(a) > 1 else ""),
}


def main() -> int:
    if len(sys.argv) < 2 or sys.argv[1] not in TOOLS:
        print(__doc__)
        print("tools:", ", ".join(sorted(TOOLS)))
        return 2
    name, args = sys.argv[1], sys.argv[2:]
    result = TOOLS[name](args)
    print(result if isinstance(result, str) else json.dumps(result, indent=1, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
