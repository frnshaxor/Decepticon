# auto_chain: langkah, dan yang bisa diimprovisasi

## Langkah sekarang (live-only, lab sudah divalidasi)

```
1. resolve user        CVE -> folder work/cves/<CVE> (atau cves-public)
2. scope               host harus ada di scope.json (daftar aset operator)
3. preflight           versi target vs rentang CVE (cabang-aware)
4. driver              poc.py/sh yang menerima argumen target
5. classify            output driver -> level bukti L0..L4
6. ledger              simpan cve|target -> level, skip kalau L2+ < 24 jam
7. report              reports/auto-chain-<CVE>-<ts>.json
```

### Preflight (baru)

Membaca deskripsi NVD per cabang, bukan ceiling terbesar:

```
deskripsi: 8.2.* before 8.2.31, 8.3.* before 8.3.31, 8.4.* before 8.4.21
target   : PHP 8.4.28  -> cabang 8.4.x, fix 8.4.21 -> 8.4.28 >= fix -> TIDAK berlaku
```

Contoh nyata: `CVE-2025-14179` di `app.menvorainterasia.com` sekarang di-skip
dengan alasan versi, bukan menembak sia-sia.

### Ledger (baru)

`reports/ledger.json` menyimpan `CVE|target -> {ts, level}`. Kalau sudah L2+ dalam
24 jam, chain tidak diulang.

### Klasifikasi bukti (baru)

Marker eksplisit saja: `uid=0(`, `FLAG-`, `ROWS=n`, `/etc/passwd`, `SQLSTATE`.
Tidak ada tebakan dari status code.

## Mode implant (web shell di dalam chain)

Setelah upload berhasil, chain tidak berhenti di "200 OK": implant dijalankan dan
probe-nya jadi bukti.

```bash
python3 menvora_tools.py auto_chain --implant --target http://127.0.0.1:8085 \
    --upload 'http://127.0.0.1:8085/upload.php?tier=2'
# MCP: implant_chain(target, upload, field)
```

Langkah: build implant -> multipart upload polyglot PNG -> path tersimpan ->
probe bertanda tangan -> level bukti. Probe yang mengembalikan `uid` + `php`
dihitung **L4** (kode kita berjalan), bukan L2 dari status code.

Hasil uji di lab ketat (`disable_functions` + `open_basedir`):

```json
{"ok": true, "proof_level": 4,
 "stored": "/data/waf-lab/webroot/uploads/....jpg"}
```

## Rekomendasi improvisasi (urut dampak)

1. **Kontrak driver standar.** Sekarang driver bebas: `poc.py <url>`. Standarkan
   `--target`, `--session cookies.txt`, `--oob`, `--json` supaya chain bisa
   memanggil semuanya dengan cara sama.
2. **Sesi terautentikasi.** 60-70% CVE app butuh login. Tambah `--login user:pass`
   yang mengambil cookie lewat form login, simpan per host, pakai di driver.
3. **OOB terverifikasi.** Blind RCE/SSRF/XXE tidak terlihat di response. Integrasikan
   interactsh (`interactsh-client`) dan cocokkan callback ke tiap attempt.
4. **Kontrol negatif otomatis.** Sebelum exploit, ukur baseline endpoint (status,
   panjang, hash body), lalu bandingkan setelah payload. Tanpa ini, "200 OK" bisa
   disalahartikan sebagai sukses.
5. **Chaining multi-CVE.** Info leak -> auth bypass -> upload -> RCE. Perlu format
   chain deklaratif: `steps: [{cve, extract: {...}}, ...]` dengan variabel antar
   langkah (token, path).
6. **Rate & jitter.** Satu request per 1-3 detik per host, backoff saat 403/429,
   berhenti kalau WAF mulai memblokir (deteksi marker).
7. **Pemilihan target per CVE.** Pakai `recon/<host>/cve-fit.json` supaya chain
   hanya mencoba CVE yang produknya ada di target.
8. **Bukti terstruktur.** Simpan request+response mentah, hash, timestamp, dan
   verdict bukti (L0..L5) dalam satu manifest yang bisa dilampirkan ke laporan.
9. **Rollback/cleanup.** Kalau chain menulis file atau membuat akun di target,
   catat dan sediakan langkah pembersihan.
10. **Paralelisasi aman.** Batasi N chain bersamaan per host, dan jangan jalankan
    dua chain yang menembak endpoint sama.

## Status

| Item | Status |
|---|---|
| preflight versi | selesai |
| klasifikasi bukti | selesai |
| ledger anti-ulang | selesai |
| kontrak driver, sesi, OOB, chaining | belum |
