# CloakBrowser sebagai browser Decepticon

Tujuan: melewati Cloudflare Turnstile / bot wall dengan browser stealth.
Sumber: https://github.com/CloakHQ/cloakbrowser (npm/pip `cloakbrowser`).

## Apa yang ditambahkan

| File | Isi |
|---|---|
| `packages/decepticon/decepticon_sandbox/web/templates/cloakbrowser_chrome.js` | fetcher berbasis `launchPersistentContext` dari `cloakbrowser` |
| `packages/decepticon/decepticon_sandbox/web/executor.py` | `INSANE_BROWSER=cloak` memilih template CloakBrowser |

Tidak ada browser bawaan yang diganti paksa: default tetap Playwright
(`playwright_real_chrome` / `playwright_mobile_chrome`). CloakBrowser aktif kalau
diminta lewat env.

## Free tier

CloakBrowser punya key gratis (1 sesi bersamaan, binary terbaru):

```bash
npx cloakbrowser login     # butuh terminal interaktif: masukkan email, konfirmasi
```

Key disimpan di `~/.cloakbrowser/license.key`. Executor menerima key dari
`CLOAKBROWSER_LICENSE_KEY` **atau** file itu. Karena free tier hanya 1 sesi,
jangan jalankan dua fetch CloakBrowser bersamaan.

## Instalasi

```bash
npm i -g cloakbrowser
export CLOAKBROWSER_LICENSE_KEY=<key dari cloakbrowser.dev>
# opsional, simpan binary di /data supaya tidak menuhin root
export CLOAKBROWSER_CACHE_DIR=/data/cloakbrowser
```

## Pakai

```bash
export INSANE_BROWSER=cloak
# lalu web_fetch / web_search seperti biasa; executor memilih cloakbrowser_chrome.js
```

Kalau `CLOAKBROWSER_LICENSE_KEY` belum ada, executor tetap memakai jalur Playwright
(tidak error, tidak menggantung). License check CloakBrowser sendiri tidak di-bypass.

Kontrak I/O sama dengan template Playwright: stdin JSON
`{url, profileDir, timeout, headless, waitSelector}`, stdout envelope
`{html, finalUrl, status, cookies, userAgent, automation}`. Jadi cookie bridge
dan validasi Python tidak berubah.

## Status uji

- `node --check` template: lolos.
- `require('cloakbrowser')` dan export `launchPersistentContext`: terverifikasi di box ini.
- Launch binary belum diuji di sini: butuh key + binary download. Di sandbox Decepticon,
  pasang dependency dan key lalu jalankan satu fetch Turnstile.

## Catatan

- `humanize=True` tersedia di API CloakBrowser kalau perlu gerakan manusiawi.
- Proxy residensial sering dibutuhkan untuk Turnstile; set di CloakBrowser options kalau perlu.
