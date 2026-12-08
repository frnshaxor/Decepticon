# Audit kompetitif: Decepticon vs framework AutoPT terbuka (Des 2026)

Sumber: README repo resmi (diambil 8 Des 2026) + artikel perbandingan + benchmark publik.
Yang dibandingkan hanya mekanisme, bukan klaim marketing.

| Repo | Bintang | Yang jadi acuan |
|---|---:|---|
| [usestrix/strix](https://github.com/usestrix/strix) | ~75k | graph of agents, PoC validation, Caido, viewer |
| [KeygraphHQ/shannon](https://github.com/KeygraphHQ/shannon) | ~52k | white-box + black-box, "no exploit no report", SARIF, CI/CD |
| [vxcontrol/pentagi](https://github.com/vxcontrol/pentagi) | ~34k | pgvector memory, knowledge graph, summarizer, reflector |
| [aliasrobotics/cai](https://github.com/aliasrobotics/cai) | ~9.8k | blackboard multi-scaffold, guardrail riset |
| [GreyDGL/PentestGPT](https://github.com/GreyDGL/PentestGPT) | — | harness tipis di atas Claude Code/Codex |
| [protectai/vulnhuntr](https://github.com/protectai/vulnhuntr) | — | call-chain slicing dari input remote ke sink |

## Matriks kemampuan

| Kemampuan | Strix | Shannon | PentAGI | CAI | Decepticon |
|---|---|---|---|---|---|
| Multi-agent | graf agen dinamis | pipeline bertahap | tim + delegasi | multi-agen paralel | 23 agen, LangGraph |
| White-box / SAST | SAST+DAST | agentic code analysis | ✗ | ✗ | **✗** |
| Call-chain / taint | ✗ | ya (implisit) | ✗ | ✗ | **✗** |
| Rekonsiliasi temuan (2 stream) | ✗ | ya | ✗ | ✗ | **✗** |
| PoC wajib sebelum lapor | ya | ya | ✗ | ✗ | ya (verifier + evidence) |
| OOB / callback | ✗ | ✗ | ✗ | ✗ | **✗** |
| Memory jangka panjang | ✗ | workspace resume | pgvector + Neo4j | konteks | Neo4j KG, resume |
| Summarizer / reflector | ✗ | ✗ | ya | ✗ | **tipis** |
| Blackboard multi-scaffold | ✗ | ✗ | ✗ | ya (19/33 vs 15/33 Cybench) | **✗** |
| Proxy interception | Caido | ✗ | ✗ | ✗ | Caido/Burp |
| Spec-driven API (OpenAPI/Postman) | ya | ✗ | ✗ | ✗ | **✗** |
| SARIF + CI/CD | ✗ | ya (GH Action, GitLab CI) | REST/GraphQL | ✗ | SARIF ada, paket CI ✗ |
| Retest via replay exploit | ✗ | ya | ✗ | ✗ | **✗** |
| Benchmark publik | ✗ | ✗ | ✗ | Cybench/CTF | ExploitBench, cve_bench, DreadGoad, MHBench |
| Model agnostic | ya | ya | 10+ provider | 300+ | ya |

Kesimpulan cepat: Decepticon sudah unggul di eksekusi (tools, CVE chain, MCP, benchmark
internal), tapi **lemah di sisi masukan** (tidak ada analisis source code) dan **di sisi bukti
tak-langsung** (tidak ada OOB).

## 10 rekomendasi, urut dampak

### 1. Pipeline white-box: SAST → exploitation queue → rekonsiliasi
Shannon membuktikan kombinasinya: analisis kode menghasilkan kandidat, recon menghasilkan
kandidat, keduanya di-merge/dedupe, lalu hanya yang berhasil dieksploit yang dilaporkan.
Decepticon tidak punya jalur ini: `analyst.py` hanya menyebut semgrep/bandit/gitleaks
sebagai perintah bash, tidak ada tool first-class, tidak ada call-chain/taint
(`grep codeql|taint|"call chain"` di `packages/` = nol implementasi).
Target nyata kita (Laravel, PHP, Node) adalah aplikasi dengan source yang bisa dibaca.

- Hook: `agents/standard/sast.py` (baru), `tools/web/source.py` (tree-sitter + semgrep JSON),
  langkah `reconcile` di `workflows/catalog/bug-bounty`.
- Dedupe key: `(route, param, vuln_class)`.

### 2. Kanal OOB (interactsh) untuk bukti tak-langsung
Blind SSRF, XXE, RCE via DNS, log4j, dan semua CVE yang kita chainkan di `menvora-recovery`
tidak menghasilkan bukti in-band. Tanpa OOB, verdict-nya "mungkin" dan itu sumber false
positive terbesar yang tersisa. Di repo ini `interactsh` nol di `*.py` — belum ada sama sekali.

- Hook: `tools/network/oob.py` (client interactsh + poller), state finding `oob-confirmed`,
  dipakai `tools/auto_chain.py` sebagai oracle kedua.

### 3. Blackboard multi-scaffold
CAI mengukur 19/33 vs 15/33 di Cybench hanya dengan menggabungkan scaffold berbeda; artikel
2026 juga mencatat Claude Code dan Kimi CLI mengalahkan 13 framework AutoPT. Artinya: harness
sederhana + model kuat menang, dan tidak ada satu harness yang selalu terbaik.

- Hook: registry scaffold di `tools/orchestration/` — (a) LangGraph internal, (b) eksternal
  `claude`/`codex` CLI, (c) single-shot tool chain; papan tulis bersama = KG Neo4j yang sudah ada;
  arbitrase berdasarkan bukti, bukan suara.

### 4. Summarizer + reflector per langkah
PentAGI memakai global/assistant summarizer, reflector, dan tool-call limit supaya model kecil
tetap waras. Decepticon punya `summariz` tapi `reflector` hanya 2 kemunculan.

- Hook: middleware di `decepticon/middleware/`, aturan kritik yang sama dengan
  `auto_chain.assess()` (klaim tanpa data konkret = turun level), diangkat ke semua finding.

### 5. Retest dengan replay exploit
Shannon memverifikasi perbaikan dengan memutar ulang exploit, bukan scan ulang penuh. Ini juga
artefak yang dibayar klien: "sebelum/sesudah".

- Hook: `tools/verification.py` + ledger `reports/ledger.json` yang sudah ada; simpan request
  sequence tiap finding, lalu `retest <finding>` → fixed / not fixed + diff.

### 6. Paket CI/CD + gate severity
Shannon mendapat traksi besar dari GitHub Action dan GitLab CI component, dengan gate hanya
untuk `status: exploited` (hipotesis kode tidak menggagalkan pipeline). Decepticon punya SARIF
tapi belum ada paket `action.yml` / `.gitlab-ci.yml` component.

- Hook: `ci/github-action/action.yml`, `ci/gitlab/component.yml`, upload SARIF, artefak bukti.

### 7. Spec-driven API coverage
Strix menguji setiap endpoint yang dideklarasikan OpenAPI/Postman, bukan hasil crawl. Untuk
target API (dan Laravel dengan `api.php`) ini langsung menambah cakupan tanpa menebak.

- Hook: `tools/web/spec.py` (parse OpenAPI 3/Postman v2) → daftar route → masukkan ke antrean
  scanner, tandai `declared` vs `discovered`.

### 8. Skor CyberGym L1 sebagai pembanding eksternal
CyberGym: 1.507 CVE nyata, agent terbaik ~20% end-to-end. Benchmark internal kita
(ExploitBench, cve_bench) bagus untuk regresi, tapi tidak bisa dibandingkan dengan dunia.

- Hook: loader di `benchmark/cybergym/` mengikuti pola `benchmark/cve_bench/`;
  laporkan pass@1 + biaya per instance.

### 9. Akuntansi biaya dan waktu per temuan
CAI menjual 3.600× lebih cepat dan 156× lebih murah; pembeli membandingkan angka itu, bukan
jumlah tool. Decepticon sudah punya telemetry, tinggal dijadikan bagian laporan.

- Hook: `tools/reporting/` — token, USD, wall-clock, jumlah tool call per finding.

### 10. Pertahanan prompt-injection pada agen
Agen pentest membaca HTML/JS milik target. Isi itu untrusted dan bisa menyuruh agen menjalankan
perintah. CAI punya riset guardrail empat lapis untuk ini.

- Hook: bungkus semua output tool sebagai konten tak-terpercaya, tolak instruksi yang muncul
  dari dalam output target, dan batasi tool destruktif lewat middleware yang sudah ada.

## Yang tidak perlu dikejar

- Dukungan 300+ model: bukan bottleneck, dan biayanya besar.
- Dashboard web cantik: `strix view` bagus, tapi Decepticon sudah punya laporan + MCP.
- Menambah tool scanner generik: 158 modul tool sudah jauh di atas rata-rata; nilai berikutnya
  ada di *evidence quality*, bukan di jumlah tool.

## Angka yang perlu diingat

- CyberGym L1: agent+mohdel terbaik ~20% (1.507 CVE nyata) — plafon realistis, bukan 100%.
- CAI blackboard: 19/33 vs 15/33 di Cybench — penggabungan scaffold menang.
- Shannon: hanya temuan `status: exploited` yang masuk laporan dan gate CI.
- Artikel 2026: Claude Code 72 dan Kimi CLI 69 mengalahkan mayoritas framework AutoPT.
