# WAF chain: dari deteksi ke rantai exploit

Dokumentasi tool `waf_chain` di `tools/waf_chain.py`.
Semua temuan berasal dari lab sendiri di zone milik owner (Cloudflare), 2026-12-08.

## Cara pakai

```bash
python3 menvora_tools.py waf_chain https://target
# laporan: reports/waf-chain-<host>-<ts>.md dan .json
```

Alur:

1. `waf_classify` — CF edge atau origin.
2. Matrix: signature yang sama (log4j `${jndi:...}`, shellshock `() { :; };`) dikirim di
   `query`, `header`, `cookie`, `path`, `body-form`, `body-json`, `body-text`, `body-xml`,
   `body-chunked`.
3. Analisis: bypass dianggap ada hanya kalau signature **diblokir di satu penempatan**
   dan **lolos di penempatan body**. Kalau tidak ada yang diblokir sama sekali,
   verdict = `inconclusive` (WAF tidak terbukti aktif), bukan "bypass".
4. Kalau bypass: susun rencana rantai (JNDI/LDAP untuk log4j, CGI untuk shellshock).

## Hasil yang sudah terbukti di lab

| Uji | Hasil |
|---|---|
| header/cookie/path/query log4j | 403 diblokir |
| body log4j (semua content-type) | lolos |
| header shellshock | 403 diblokir |
| body shellshock | lolos |
| Rantai penuh | body -> log4j JNDI -> LDAP `javaSerializedData` -> deserialisasi -> RCE |

Bukti rantai penuh: `labs/waf-bypass-to-rce-full-chain.md`.

## Batasan

- `SIGS` sekarang 15 signature (log4j, shellshock, sqli + 3 varian encoding,
  xss + 2 varian, ssti, lfi, xxe, cmdi, ssrf). Tambah di `waf_body_bypass.py`
  kalau perlu; CLI menerima filter: `waf_chain <url> sqli,xss`.
- Rencana rantai terstruktur ada di `CHAIN_SPECS` (`waf_chain.py`): langkah,
  verifikasi, dan target level bukti per kelas.
- Bypass di level WAF ≠ dampak. Dampak butuh origin yang benar-benar memproses payload.
- Mode `inconclusive` harus dibaca apa adanya: belum tentu WAF lemah, bisa jadi ruleset tidak aktif.

## Sinkronisasi ke Decepticon

`menvora_tools.py` adalah dispatcher CLI. Untuk didaftarkan sebagai tool MCP di server
Decepticon upstream, ikuti pola di `packages/decepticon/decepticon/mcp_server/tools_*.py`
dan panggil fungsi `run()` dari `waf_chain`.
