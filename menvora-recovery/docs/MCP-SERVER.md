# Decepticon MCP server

Server HTTP yang membungkus toolset Menvora (`tools_menvora.py`, 13 tool).

```
decepticon-mcp.service          /data/venvs/decepticon-mcp/bin/python mcp_server.py --host 127.0.0.1 --port 8765
                                http://127.0.0.1:8765/mcp  (streamable-http)
```

## Auth

`DECEPTICON_MCP_TOKEN` di `/etc/decepticon-mcp.env`. Tanpa header
`Authorization: Bearer <token>` semua request dijawab 401. Server menjalankan
scanner dan chain, jadi tidak pernah dibuka tanpa token.

`DECEPTICON_MCP_HOSTS` = daftar hostname yang boleh jadi Host header
(FastMCP menolak host lain dengan 421). Sekarang: `decepticon.franshaxor.web.id`.

## Tool

```
waf_classify  waf_origin  waf_learn  waf_assess  waf_chain
recon_deep    cve_fit
auto_chain
appsec_discover  appsec_session  appsec_scan
web_cve_lookup   web_cve_match
taint_scan       reconcile_findings
oob_token        oob_poll         oob_list
summarize_output reflect_finding
manual_open      manual_request   manual_shell    manual_payload
manual_listener  manual_listener_poll  manual_listener_send  manual_listener_stop
manual_note      manual_log       manual_close
manual_tools     manual_run       privesc_enum
implant_build    implant_lab      implant_chain
```

## Pipeline ofensif (taint -> reconcile -> oob -> reflect)

| Tool | Fungsi |
|---|---|
| `taint_scan(path)` | call-chain source->sink: Python (ast, termasuk antar-fungsi), PHP/JS (line-based) |
| `reconcile_findings(files)` | gabung temuan banyak tool: normalisasi kelas, dedupe `(host,path,param,class)`, level tertinggi menang, antrean berperingkat |
| `oob_token/oob_poll/oob_list` | callback HTTP di `oob.franshaxor.web.id` untuk membuktikan blind SSRF/XXE/RCE |
| `summarize_output/text` | kompres output tool, marker error/bukti dipertahankan |
| `reflect_finding(finding)` | level bukti, keyakinan, alasan, langkah berikutnya |

Workflow `web-exploitation` (recon -> fingerprint -> source-review ->
prioritize -> waf-analysis -> exploit -> verify -> report) ada di
`packages/decepticon/decepticon/workflows/catalog/web-exploitation/WORKFLOW.md`
dan tervalidasi oleh `WorkflowSnapshot.from_source`.

Alur manual (seperti `appsec_*`, tapi untuk eksekusi): `manual_open` →
`manual_request`/`manual_shell`/`manual_payload`/`manual_listener` → `manual_close`.
Semua request, output, dan data shell tercatat di `~/.decepticon/manual/<sid>/`
(`transcript.jsonl`, `http/`, `listener.log`). Katalog tool OSS dan gap-nya:
`docs/TOOL-AUDIT.md`.

Callback listener: `decepticon-oob.service` di `127.0.0.1:8767`, ingress tunnel
`oob.franshaxor.web.id`. Data di `~/.decepticon/oob/`.

## Tanpa gerbang otorisasi

`DECEPTICON_NO_ROE` (default `1`) mematikan seluruh acara otorisasi di runtime:
`plan/roe.json` tidak dibuat, `TimeWindowMiddleware` tidak mem-pause run, dan
tidak ada policy jaringan yang dikompilasi dari blok mesin. Set `0` untuk
mengembalikan perilaku bergerbang.

## Klien

| Klien | Entri config | Transport |
|---|---|---|
| opencode (lokal) | `decepticon` | stdio (`mcp_server.py --stdio`) |
| opencode (publik) | `decepticon-public` (ditambah setelah tunnel hidup) | `https://decepticon.franshaxor.web.id/mcp` + bearer |
| lain | — | `http://127.0.0.1:8765/mcp` + bearer |

opencode tidak bisa memakai URL loopback untuk MCP remote (gagal konek), karena
itu jalur lokal memakai stdio dan jalur publik memakai domain tunnel.

## Tunnel (aktif)

Dibuat lewat MCP `cloudflare-franshaxor` (akun `Alvin.krisdianto69@gmail.com`,
zone `franshaxor.web.id`), bukan lewat CLI, karena akun ini tidak punya cert.pem
di box:

```
tunnel   decepticon          86f7b1d9-9acf-4e46-b930-708b1da18fa9   status healthy, 1 koneksi
ingress  decepticon.franshaxor.web.id -> http://127.0.0.1:8765
         (catch-all http_status:404)
dns      decepticon.franshaxor.web.id CNAME <tunnel>.cfargotunnel.com, proxied
         (menggantikan A 185.205.222.174 yang lama)
service  cloudflared-decepticon.service  /etc/cloudflared/decepticon.env
```

Catatan: skema tool MCP `tunnels_config_update` mewajibkan `hostname` di setiap
rule, sedangkan API Cloudflare minta catch-all tanpa hostname. Nilai
`hostname: ""` memenuhi keduanya.

Token tunnel bisa diambil ulang kapan saja:

```
tools["cloudflare-franshaxor"].tunnels_token_get(account_id, tunnel_id)
```

## Uji

```bash
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8765/mcp   # 401 (tanpa token)
python3 /tmp/mcpcheck3.py https://decepticon.franshaxor.web.id/mcp   # ok 13 tools (dengan token)
```

Jalur publik sudah diverifikasi lewat quick tunnel Cloudflare: 401 tanpa token,
13 tool dengan token, termasuk penolakan Host header asing (421) sebelum
allowlist hostname diisi.
