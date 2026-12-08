# Tool inventory (recovered)

Sources: `DECEPTICON-LIVE.md` (46 tools live), `DECEPTICON-INTEGRATION.md`,
`/tmp/review/decepticon-runbook.txt`, and tool names found in the old
`openbot.db` transcripts (counts in parentheses).

## A. Upstream server tools (still in this repo)

| Tool | Status |
|---|---|
| decepticon_start_engagement (6) | ada di `packages/decepticon/decepticon/mcp_server/` |
| decepticon_engagement_status (15) | ada |
| decepticon_engagement_state (5) | ada |
| decepticon_engagement_findings (7) | ada |
| decepticon_list_engagements (8) | ada |
| decepticon_list_graphs (5) | ada |
| decepticon_transcript (9) | ada |
| decepticon_send_message (2) | ada |
| decepticon_cancel_engagement (5) | ada |
| decepticon_watch (4) | ada |
| decepticon_plugin_bundles | ada |
| decepticon_plugin_enable / disable | ada |
| decepticon_blue_* (8) | ada |

## B. Custom layer: reimplemented in `tools/`

| Tool | Fungsi | Status |
|---|---|---|
| waf_classify | klasifikasi CF edge / origin / originless | `waf.py` |
| waf_origin | cari origin di balik WAF | `waf.py` |
| waf_learn | rekam perilaku WAF per parameter | `waf.py` |
| waf_assess | gabung learn -> `WAF-<host>.json` | `waf.py` |
| waf_chain | matrix bypass -> rencana rantai otomatis + laporan | `waf_chain.py` |
| web_fingerprint / web_fingerprint_live | stack, versi, header | `web_cve.py` (match) |
| web_match | cocokkan fingerprint ke CVE | `web_cve.py` |
| web_detect_plan | rencana deteksi per stack | `web_cve.py` |
| web_priority_matrix | ranking target/CVE | `web_cve.py` |
| web_cve_lookup (6) | detail CVE | `web_cve.py` |
| web_cve_catalog (5) | daftar CVE | `web_cve.py` |
| web_cve_match (9) | produk+versi -> CVE | `web_cve.py` |
| web_cve_priority_matrix (4) | ranking | `web_cve.py` |
| web_cve_latest (6) | CVE terbaru | `web_cve.py` |
| web_cve_poc_template (4) | skeleton PoC | `web_cve.py` |
| web_cve_chain_plan (7) | rencana rantai exploit | `web_cve.py` |
| web_cve_remediation (3) | saran fix | `web_cve.py` |
| appsec_discover | crawl route/form/API | `appsec.py` |
| appsec_session | login + simpan sesi | `appsec.py` |
| appsec_scan | scan permukaan setelah sesi | `appsec.py` |

## C. Custom layer: server-state tools, tidak bisa dipulihkan persis

| Tool | Kenapa | Pengganti |
|---|---|---|
| decepticon_jobs (8) | butuh job store server | `systemctl status redteam-cve-loop*` + `work/cves/state.json` |
| decepticon_auto_chain (6) | orkestrasi graph server | `cve_loop.py` track A/B |
| decepticon_auto_loop (2) / _status | scheduler server | dua service systemd |
| decepticon_workspace_list/read (6) | workspace server hilang | langsung baca filesystem |
| decepticon_spiderfoot_scan (2) | integrasi eksternal | `web_cve.py` + recon manual |
| decepticon_web_cve_chains (4) | catalog server | `web_cve.py chain_plan` |

## D. Yang tidak bisa dipulihkan sama sekali

- 27 chains, 28 graphs, findings, evidence, workspace.
- Model `custom/menvora` (LiteLLM). Pengganti: `9routers/subqs/subq-savant-latest`.
