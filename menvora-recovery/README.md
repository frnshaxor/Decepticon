# Decepticon custom-layer recovery

The old Decepticon box is gone. This directory rebuilds the custom layer that
was built on top of upstream Decepticon, so the work is not lost again.

## What survived

| Source | Where | What it gives |
|---|---|---|
| Upstream + fork code | this repo (`main`) | the MCP server, engagement lifecycle, plugins, blue tools |
| Tool briefing | `DECEPTICON-LIVE.md` (lab host) | tool names, counts, WAF workflow, model note |
| Integration doc | `DECEPTICON-INTEGRATION.md` | live updates, chains, graphs |
| Old agent transcripts | `openbot.db.bak-*` | which tools were actually called, with arguments |
| This module | `menvora-recovery/` | reimplemented custom tools + specs |

## What is gone for good

- Server state: 27 chains, 28 graphs, workspaces, findings, evidence.
- The `custom/menvora` model behind LiteLLM.
- Exact tool schemas of the lost MCP (only names and usage survive).

## Merged into the Decepticon MCP server

`packages/decepticon/decepticon/mcp_server/tools_menvora.py` registers 13 tools
from this recovery layer, wired in `server.py` via `register_menvora_tools(mcp)`:

```
waf_classify  waf_origin  waf_learn  waf_assess  waf_chain
recon_deep    cve_fit
auto_chain
appsec_discover  appsec_session  appsec_scan
web_cve_lookup   web_cve_match
```

Semua tetap bisa dipakai tanpa MCP lewat CLI:
`python3 menvora_tools.py <tool> [args]`.

## What is reimplemented here

```
tools/waf.py       waf_classify, waf_origin, waf_learn, waf_assess
tools/web_cve.py   web_cve_lookup, web_cve_catalog, web_cve_match,
                   web_cve_priority_matrix, web_cve_latest, web_cve_poc_template,
                   web_cve_chain_plan, web_cve_remediation
tools/appsec.py    appsec_discover, appsec_session, appsec_scan
menvora_tools.py   CLI dispatcher: python menvora_tools.py <tool> [args]
```

See `TOOLS.md` for the full inventory and `RUNBOOK.md` for how to bring it back
up and register the tools into the upstream MCP server.
