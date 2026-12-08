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
```

## Klien

| Klien | Entri config | Transport |
|---|---|---|
| opencode (lokal) | `decepticon` | stdio (`mcp_server.py --stdio`) |
| opencode (publik) | `decepticon-public` (ditambah setelah tunnel hidup) | `https://decepticon.franshaxor.web.id/mcp` + bearer |
| lain | — | `http://127.0.0.1:8765/mcp` + bearer |

opencode tidak bisa memakai URL loopback untuk MCP remote (gagal konek), karena
itu jalur lokal memakai stdio dan jalur publik memakai domain tunnel.

## Tunnel

`decepticon.franshaxor.web.id` ada di akun Cloudflare yang berbeda dari akun MCP
yang aktif (`Franshax1033`, isinya `menvorainterasia.com` + `nusarouter.web.id`).
Tunnel harus dibuat dari akun pemilik zone itu:

```bash
# A. dengan API token akun tersebut (Account:Cloudflare Tunnel:Edit, Zone:DNS:Edit)
scripts/tunnel_decepticon.sh --api-token <TOKEN> franshaxor.web.id

# B. dengan tunnel token dari dashboard (Zero Trust > Networks > Tunnels)
scripts/tunnel_decepticon.sh --tunnel-token <TOKEN>
```

Skrip A membuat tunnel `decepticon`, ingress `http://127.0.0.1:8765`, CNAME
`decepticon` -> `<tunnel>.cfargotunnel.com`, lalu memasang
`cloudflared-decepticon.service`. Skrip B hanya memasang service (hostname
diarahkan di dashboard).

## Uji

```bash
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8765/mcp   # 401 (tanpa token)
python3 /tmp/mcpcheck3.py https://decepticon.franshaxor.web.id/mcp   # ok 13 tools (dengan token)
```

Jalur publik sudah diverifikasi lewat quick tunnel Cloudflare: 401 tanpa token,
13 tool dengan token, termasuk penolakan Host header asing (421) sebelum
allowlist hostname diisi.
