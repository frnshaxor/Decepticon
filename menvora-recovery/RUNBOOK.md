# Runbook

## Pakai tools yang sudah dipulihkan

```bash
cd menvora-recovery
python3 menvora_tools.py waf_classify https://app.menvorainterasia.com
python3 menvora_tools.py waf_origin menvorainterasia.com
python3 menvora_tools.py waf_assess https://target/?q=1 q
python3 menvora_tools.py web_cve_lookup CVE-2026-49261
python3 menvora_tools.py web_cve_match mariadb
python3 menvora_tools.py web_cve_poc_template CVE-2026-49261
python3 menvora_tools.py appsec_discover https://target
python3 menvora_tools.py appsec_session https://target/login admin@x.test password123
python3 menvora_tools.py appsec_scan https://target /tmp/appsec-cookies.txt
```

Semua output JSON. Path index CVE bisa di-override: `MENVORA_CVE_INDEX=...`.

## Menjalankan Decepticon upstream lagi

```bash
cd /data/workspace/Decepticon
docker compose -f docker-compose.dev.yml config   # lihat service dan env yang dibutuhkan
# atau pakai Python langsung:
python3 -m venv .venv && . .venv/bin/activate
pip install -e packages/decepticon-core -e packages/decepticon-sdk -e packages/decepticon
python -m decepticon.mcp_server      # server MCP lokal
```

Model: isi router LLM ke `http://127.0.0.1:20128/v1` (9router) dengan model
`subqs/subq-savant-latest` dan kunci dari lab host.

## Mendaftarkan tools recovery ke MCP server

Pola upstream ada di `packages/decepticon/decepticon/mcp_server/tools_*.py`:

1. Buat `tools_menvora.py` di folder itu.
2. Import modul dari `menvora-recovery/tools/`.
3. Daftarkan dengan `@mcp.tool` / `register_*` mengikuti file lain.
4. Panggil `register_menvora_tools(...)` dari `build_server()` di `server.py`.

## Aturan backup (jangan kejadian lagi)

- Setiap sesi kerja yang berarti: commit + push ke `frnshaxor/Decepticon`, branch `menvora/recovery`.
- Jangan simpan satu-satunya salinan di box sementara.
- Data server (workspace, findings, chain state) tidak pernah di-commit; yang di-commit kode, konfigurasi, dan dokumentasi.
- Kalau ada tool baru dibuat lagi: update `TOOLS.md` di commit yang sama.
