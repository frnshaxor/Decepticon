# Recon mendalam: metodologi + implementasi

Sumber yang gue pakai (repo terbuka, sudah terbukti dipakai di engagement nyata):

| Sumber | Yang diambil |
|---|---|
| [six2dez/reconFTW](https://github.com/six2dez/reconFTW) | urutan pipeline: OSINT → host → web analysis → vuln checks; daftar tool per tahap |
| [owasp-amass/amass](https://github.com/owasp-amass/amass) | disiplin passive vs active, graph data |
| [projectdiscovery/katana](https://github.com/projectdiscovery/katana) | crawling headless + parsing JS untuk endpoint |
| [projectdiscovery/nuclei](https://github.com/projectdiscovery/nuclei) | template CVE/exposure/DAST |
| [owasp wstg](https://owasp.org/www-project-web-security-testing-guide/) | information gathering, config/deployment |

reconFTW memecah recon menjadi: OSINT, subdomain enumeration, host probing,
web analysis (screenshot, URL extraction, JS, GraphQL, fuzzing), lalu vulnerability
checks (CVE, DAST, SSRF, LFI, parameter fuzzing). Untuk scope kita yang hanya dua
host, tahap subdomain tidak dipakai; sisanya dipakai semua.

## Implementasi: `tools/recon_deep.py`

```bash
python3 menvora_tools.py recon_deep https://app.menvorainterasia.com [depth]
python3 menvora_tools.py cve_fit app.menvorainterasia.com
```

Tahapan:

1. **Probe** — status, header, cookie, TLS, security header, deteksi WAF.
2. **Crawl** — BFS same-host, kedalaman default 2, maksimum 200 URL, skip aset biner.
3. **JS mining** — unduh setiap file JS, ambil endpoint (`"/api/..."`) dan pola secret
   (AWS, Google API, Stripe, GitHub token, Slack, JWT, private key, APP_KEY, basic auth).
4. **Parameter inventory** — query string + field form, dikelompokkan per sumber.
5. **Path probing** — `.env`, `.git`, composer, log Laravel, Telescope, Ignition,
   Horizon, Swagger/OpenAPI, GraphQL, backup, admin/login.
6. **Version hunt** — halaman error/debug yang terbuka (mis. 405 besar) diparsing untuk
   versi Laravel/PHP.
7. **CVE fit** — fingerprint → `web_cve.match` → kandidat CVE + skor.

Output per host di `recon/<host>/`: `summary.json`, `urls.txt`, `params.json`,
`js_findings.json`, `cve-fit.json`, `REPORT.md`.

## Hasil pada host kita

```text
server    LiteSpeed
php       8.4.28
framework laravel 12.49.0  (dari halaman 405 /password)
urls      29   params 20   js 8   endpoints 1   secrets 0
menarik   /.git/* -> 403, /robots.txt, /sitemap.xml, /admin, /login
```

Kandidat CVE dari fingerprint: LiteSpeed cPanel plugin (perlu verifikasi versi),
PHP 8.4.28 (di atas rentang beberapa CVE PHP yang sudah fixed), Laravel 12.49.0.

## Kenapa ini "mendalam"

- Bukan hanya header: versi framework diambil dari artefak yang bocor.
- Endpoint dikumpulkan dari JS, bukan hanya link HTML.
- Parameter diinventarisasi lengkap dengan sumbernya (query vs form).
- Kandidat CVE dipilih dari fingerprint, bukan dari daftar umum.
- Semua bukti mentah disimpan, jadi bisa direproduksi.

## Batasan jujur

- Crawler ini milik sendiri (stdlib), bukan katana. Kalau situs punya SPA berat,
  jalankan `katana -u <url> -jc -d 3` dan masukkan hasilnya ke `urls.txt`.
- Belum ada bypass Turnstile di jalur crawl; kalau ketemu challenge, pakai
  `INSANE_BROWSER=camoufox` lewat `web_fetch`.
- Tidak ada subdomain enumeration — di luar scope.
