# Audit WAF bypass, SQLi, XSS, dan pembelajaran red team (8 Des 2026)

## 1. Metode

- Matrix `tools/waf_chain.py`: signature sama dikirim ke 9 penempatan (`query`,
  `header`, `cookie`, `path`, `body-form`, `body-json`, `body-text`, `body-xml`,
  `body-chunked`), lalu dianalisis: bypass sah hanya kalau ada penempatan yang
  **diblokir** dan penempatan body yang **lolos**.
- 15 signature: log4j, shellshock, sqli, sqli-url, sqli-double, sqli-comment,
  xss, xss-url, xss-attr, ssti, lfi, xxe, cmdi, ssrf (+ varian).
- Target: `app.menvorainterasia.com` (scope) dan `decepticon.franshaxor.web.id`
  (aset owner sendiri, di belakang Cloudflare).
- Audit materi: `knowledge/raw/*` (17 modul), `CURRICULUM.md`, `TRAINING-LOG.md`,
  `knowledge/PROGRESS.json`.

## 2. Hasil matrix live

| Host | WAF | Signature | Request | Verdict |
|---|---|---:|---:|---|
| app.menvorainterasia.com | origin (LiteSpeed langsung) | 4 | 36 | inconclusive |
| decepticon.franshaxor.web.id | cf-edge (Cloudflare) | 13 | 117 | inconclusive |

Laporan mentah: `reports/waf-chain-<host>-<ts>.json`.

**Kenapa inconclusive, bukan "bypass".** Tidak ada satu pun penempatan yang
diblokir. Itu bisa berarti WAF tidak memeriksa lokasi tersebut, atau ruleset-nya
memang tidak punya rule untuk payload ini. Dua-duanya belum membuktikan bypass.
Bukti bypass yang sudah ada berasal dari lab sendiri dengan rules aktif:
`docs/WAF-CHAIN.md` dan `labs/waf-bypass-to-rce-full-chain.md`
(header/query diblokir, body lolos, rantai JNDI sampai RCE).

Kesimpulan operasional: untuk memvalidasi SQLi/XSS perlu WAF ber-rules aktif
(ModSecurity + CRS, atau ruleset Cloudflare yang berbayar), bukan default edge.

## 3. Kandidat auto exploit chain

Diambil dari `CHAIN_SPECS` (`tools/waf_chain.py`), tiap kelas punya langkah,
verifikasi, dan target level bukti. Tool yang dibutuhkan sudah terpasang
(sqlmap, manual toolkit, OOB, listener).

| Kelas | Pemicu | Langkah inti | Target | Tool |
|---|---|---|---:|---|
| sqli | body lolos, query diblokir | `sqlmap --dbs` → `--dump-all` → akses admin | L3 | sqlmap |
| xss | body lolos | kirim payload → cek eksekusi → exfil cookie ke OOB | L2 | manual, oob |
| ssti | body lolos | `{{7*7}}`=49 → `os.popen('id')` → shell | L4 | manual, listener |
| lfi | body lolos | `/etc/passwd` → php filter → log poison → RCE | L4 | manual, shell |
| xxe | body xml lolos | entity OOB → file read → `expect://` | L3 | oob |
| cmdi | body lolos | OOB/time → `; id` → reverse shell | L4 | oob, listener |
| ssrf | body lolos | OOB → metadata 169.254.169.254 → gopher | L3 | oob |
| log4j | body lolos | LDAP responder → gadget → deserialisasi → shell | L4 | lab ldap |
| shellshock | body lolos | `() { :; }; bash -c id` | L4 | manual |

Kelas yang paling cepat membuahkan hasil nyata: **sqli** dan **lfi** (tool sudah
matang, bukti mudah diverifikasi), lalu **ssti** dan **cmdi**.

## 4. Audit pembelajaran

Ukuran modul `knowledge/raw` (baris):

```
03-sqli 502   04-xss 597   06-ssrf 813   08-upload-rce 2150   11-zeroday 1476
13-laravel 8172   01-http 341   09-waf-cloudflare 256   12-reporting 103
14-cve-exploit 183   15-desync 133   16-laravel-deepdive 165   17-tampering 178
```

Kuat: 03/04/06/08/11/13. Yang perlu diperbaiki:

- **09-waf-cloudflare hanya 256 baris** dan drill 3 berhenti di "bypass satu
  payload SQLi/XSS" tanpa syarat bukti. Tidak ada OOB, tidak ada rantai, tidak
  ada level bukti.
- Tidak ada modul untuk: verifikasi OOB, eksploitasi manual (sesi shell), taint
  review source code, rekonsiliasi temuan, dan retest.
- **TRAINING-LOG.md tidak sinkron** dengan `knowledge/PROGRESS.json`: Verifikator
  tercatat "belum" di log, padahal 6 modul sudah `done` di progress.
- Modul 14-17 tipis (133-183 baris) tapi drill-nya sudah hands-on; itu yang
  membuatnya tetap berguna.

## 5. Perubahan yang dilakukan

- `tools/waf_body_bypass.py`: 15 signature + deteksi challenge page
  (`challenge-platform`, `Just a moment`), bukan hanya status 403.
- `tools/waf_chain.py`: `CHAIN_SPECS` terstruktur, `chain_spec()`, filter
  signature di CLI, output `chains` di laporan JSON/MD.
- `CURRICULUM.md`: Modul 18 (WAF bypass → rantai exploit dengan bukti).
- Catatan audit di `TRAINING-LOG.md`.

## 6. Langkah berikutnya

1. Siapkan lab WAF ber-rules (ModSecurity + OWASP CRS atau Cloudflare ruleset
   aktif), lalu ulangi matrix untuk sqli/xss/ssti.
2. Jalankan `sqlmap` ke parameter yang lolos, target minimal L3 (dump baris).
3. Untuk blind, ganti bukti "response berbeda" dengan `oob_token` + `oob_poll`.
4. Masukkan hasil taint/recon ke `reconcile_findings`, lalu pilih rantai
   berdasar skor, bukan berdasar kelas yang paling ramai.
