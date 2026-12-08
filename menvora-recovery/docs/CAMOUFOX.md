# Camoufox sebagai browser Decepticon

Camoufox = anti-detect Firefox open source (https://github.com/daijro/camoufox),
tanpa license key. Alternatif CloakBrowser (Chromium stealth berbayar/free tier).

## Yang ditambahkan

| File | Isi |
|---|---|
| `packages/decepticon/decepticon_sandbox/web/templates/camoufox_firefox.js` | fetcher berbasis `Camoufox({persistent_context, user_data_dir, humanize})` |
| `packages/decepticon/decepticon_sandbox/web/executor.py` | `INSANE_BROWSER=camoufox` (atau `firefox`) memilih template ini |

Tidak ada browser bawaan yang diganti paksa: default tetap Playwright
(`playwright_real_chrome` / `playwright_mobile_chrome`).

## Instalasi

```bash
npm i -g camoufox playwright-core
# kalau bentrok peer dependency:
npm i -g --legacy-peer-deps camoufox playwright-core
```

Binary Firefox diunduh saat launch pertama. Arahkan cache ke /data supaya tidak
memenuhi root disk.

## Pakai

```bash
export INSANE_BROWSER=camoufox
# lalu web_fetch / web_search seperti biasa
```

Kontrak I/O sama dengan template lain: stdin JSON
`{url, profileDir, timeout, headless, waitSelector}`, stdout envelope
`{html, finalUrl, status, cookies, userAgent, automation}`.

## Status uji

- `node --check`: lolos.
- `require('camoufox')` + export `Camoufox`: terverifikasi di box ini.
- Launch binary: belum diuji (butuh download browser build).

## Perbandingan singkat

| | CloakBrowser | Camoufox |
|---|---|---|
| Engine | Chromium | Firefox |
| Lisensi | key (free tier 1 sesi) | open source, tanpa key |
| Instalasi | `npm i cloakbrowser` | `npm i camoufox playwright-core` |
| Cocok untuk | Turnstile/bot wall agresif | scraping umum, tanpa biaya |
