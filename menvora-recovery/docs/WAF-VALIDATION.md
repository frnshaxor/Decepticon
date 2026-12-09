# Validasi implant vs WAF nyata + PHP ketat (9 Des 2026)

Lab: `shell-lab.franshaxor.web.id` (domain asli, akun Cloudflare `franshaxor.web.id`)
-> tunnel Cloudflare -> `127.0.0.1:8085` -> PHP 8.4.28 dengan profil shared hosting.

## Susunan lab

```
Cloudflare (proxied, WAF + managed ruleset + cache bypass)
  -> cfargotunnel 86f7b1d9... (cloudflared-decepticon)
     -> php -S 127.0.0.1:8085 (waf-lab.service)
        disable_functions = exec,passthru,shell_exec,system,proc_open,popen,pcntl_exec,...
        open_basedir      = /data/waf-lab:/tmp
        upload            = whitelist ekstensi/mime, getimagesize, nama acak
```

WAF yang aktif:

- custom rule `shell-lab`: blok signature di query/path (`union select`, `<script>`,
  `sleep(`, `' and 1=1`, `../`, `/etc/passwd`, `php://`, `system(`), header
  (`x-payload`, cookie `ld_preload`), dan UA (`sqlmap`, `nikto`);
- Cloudflare Managed Free Ruleset di fase `http_request_firewall_managed`;
- cache rule: bypass cache untuk hostname ini.

Konfigurasi lewat MCP `cloudflare-franshaxor`, bukan dashboard.

## Hasil

Kontrol (membuktikan WAF benar-benar hidup):

| Request | Status |
|---|---:|
| `GET /login` biasa | 404 (lolos, normal) |
| query `' UNION SELECT 1--` | **403** |
| query `<script>alert(1)</script>` | **403** |
| query `../../../../etc/passwd` | **403** |
| query `php://filter/...` | **403** |
| header `X-Payload: <script>` | **403** |
| User-Agent `sqlmap/1.9` | **403** |

Implant:

| Aksi | Status |
|---|---:|
| signed probe (cookie `_p/_q`) | **200**, JSON penuh |
| signed probe (header `X-P/X-Q`) | **200** |
| upload polyglot PNG (`has_php: true`) | **200**, tersimpan |
| port scan `127.0.0.1:8085` dari shell | **200**, `open` |
| `find` kredensial | **200**, hasil |
| `exec ls` | 200, `[no-exec]` (diblokir PHP, bukan WAF) |
| upload `decept.php` biasa | 415 (ditolak aplikasi, bukan WAF) |

## Kenapa lolos

1. **Tidak ada signature.** Semua argumen (perintah, path, port) dienkripsi
   HMAC-counter; WAF hanya melihat cookie/header base64 acak.
2. **Body tidak diperiksa di paket Free.** `http.request.body.raw` butuh WAF
   Advanced plan (API menolak dengan `20127`: "not entitled ... WAF Advanced plan
   is required"). Jadi upload dan payload di body tidak bisa diblokir oleh ruleset
   plan ini.
3. **Cabang file tetap jalan saat exec mati.** `find` dan port scan cukup dengan
   fungsi PHP biasa.

## Temuan nyata: cache CDN

Percobaan pertama tampak "shell rusak": semua op mengembalikan respons probe
pertama. Penyebabnya bukan implant, tapi Cloudflare menyimpan respons `.jpg`
(`cf-cache-status: HIT`, `age: 54`) dan level cache mengabaikan query string,
jadi cache-buster tidak menolong.

Perbaikan (semua sudah dipasang):

- cache rule `bypass` untuk `shell-lab.franshaxor.web.id` (via MCP);
- header `Cache-Control: no-store` dari implant;
- client menambahkan `_r=<acak>` per request (bisa dimatikan `--no-bust`).

Setelah itu `cf-cache-status: DYNAMIC` dan semua op benar.

## Batas

- Ini paket WAF Free. Di paket berbayar, body inspection dan managed ruleset
  lebih agresif; hasil di sini bukan klaim untuk semua paket.
- WAF tidak menganalisis TLS setelah terminasi Cloudflare terhadap isi
  terenkripsi kita - itu justru inti stealth-nya.
- Deteksi yang masih mungkin: korelasi volume/rate, reputasi IP, analisis
  statis file yang di-upload (di luar WAF), dan EDR di origin.
- `exec` tetap mati karena `disable_functions`; yang dibuktikan di sini adalah
  WAF tidak menghalangi implant, bukan bahwa PHP mengizinkan eksekusi.

## Reproduksi

```bash
systemctl status waf-lab cloudflared-decepticon
python client.py -u https://shell-lab.franshaxor.web.id/decept.php -k decept.key probe
curl -s -o /dev/null -w '%{http_code}\\n' -G https://shell-lab.franshaxor.web.id/login --data-urlencode "x=' UNION SELECT 1--"
```
