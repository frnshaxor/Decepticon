# Audit tool manual + katalog tool OSS (Des 2026)

Sumber yang dibaca langsung: README [awesome-pentest](https://github.com/enaqx/awesome-pentest),
[PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings),
[PEASS-ng](https://github.com/peass-ng/PEASS-ng), [GTFOBins](https://github.com/GTFOBins/GTFOBins.github.io),
ditambah Shannon/Strix/PentAGI/CAI yang sudah diaudit di `COMPETITIVE-AUDIT.md`.
Repo ofensif mayoritas ada di GitHub; GitLab dipakai untuk mirror dan CI component
(mis. Shannon GitLab CI), bukan tempat tool utamanya.

## Inventaris Decepticon sekarang (dihitung dari kode)

Total **252 @tool** di `packages/decepticon/decepticon/tools/`, 20 kategori:

```
research 58   reporting 20   references 15   ad 12   reversing 12
orchestration 10   defense 9   web 7+   proxy 7   cloud 6   c2 6
contracts 6   interaction 5   ops 4   evidence 2   network: recon inti
(port_scan, nmap_scan, http/dns/smb/rpc/snmp/ftp_recon, cve_scan)
```

Artinya Decepticon sudah kuat di **recon, audit, pelaporan, dan knowledge**.
Yang tipis: **eksekusi manual** (menembak, menangkap shell, berinteraksi).

## Tabel audit per domain

| Domain | Decepticon sekarang | Tool OSS terbaik | Gap | Rekomendasi |
|---|---|---|---|---|
| Recon | `port_scan`, `nmap_scan`, `service_version_scan`, `http/https/dns/smb/rpc/snmp/ftp_recon` | [nmap](https://github.com/nmap/nmap), [masscan](https://github.com/robertdavidgraham/masscan), [naabu](https://github.com/projectdiscovery/naabu), [rustscan](https://github.com/bee-san/RustScan), [amass](https://github.com/owasp-amass/amass), [subfinder](https://github.com/projectdiscovery/subfinder), [httpx](https://github.com/projectdiscovery/httpx) | cepat-cepatan port skala besar, enumerasi subdomain aktif | pinggir: recon inti sudah ada; tambah `masscan` untuk skala, bukan untuk kedalaman |
| Web | `http_history`, `jwt_*`, `cookie_audit`, `oauth_audit`, `graphql_plan` | [sqlmap](https://github.com/sqlmapproject/sqlmap), [commix](https://github.com/commixproject/commix), [SSTImap](https://github.com/vladko312/SSTImap), [dalfox](https://github.com/hahwul/dalfox), [XSStrike](https://github.com/s0md3v/XSStrike), [ffuf](https://github.com/ffuf/ffuf), [feroxbuster](https://github.com/epi052/feroxbuster), [arjun](https://github.com/s0md3v/Arjun), [katana](https://github.com/projectdiscovery/katana), [nuclei](https://github.com/projectdiscovery/nuclei) | tidak ada penguji injeksi interaktif, tidak ada fuzzing direktori | **integrasi sebagai proses lewat `manual_shell`/bash**, bukan reimplementasi |
| AD | `adcs_audit`, `dcsync_check`, `delegation_audit`, `gpo_audit`, `kerberos_classify`, `shadow_creds_audit`, `bh_ingest_*` | [impacket](https://github.com/fortra/impacket), [Certipy](https://github.com/ly4k/Certipy), [NetExec](https://github.com/Pennyw0rth/NetExec), [kerbrute](https://github.com/ropnop/kerbrute), [Responder](https://github.com/lgandx/Responder), [BloodHound](https://github.com/SpecterOps/BloodHound), [Rubeus](https://github.com/GhostPack/Rubeus) | audit ada, **eksekusi** (relay, roast, ADCS abuse) belum | prioritas 3: tambah modul eksekusi, bukan hanya cek |
| Cloud | `iam_policy_audit`, `k8s_audit`, `metadata_endpoints`, `s3_buckets_from_text`, `tfstate_audit`, `user_data_secrets` | [Pacu](https://github.com/RhinoSecurityLabs/pacu), [ScoutSuite](https://github.com/nccgroup/ScoutSuite), [Prowler](https://github.com/prowler-cloud/prowler), [trivy](https://github.com/aquasecurity/trivy), [kube-hunter](https://github.com/aquasecurity/kube-hunter), [CloudFox](https://github.com/BishopFox/cloudfox) | eksploitasi IAM (bukan cuma audit), enumerasi k8s aktif | sedang: audit sudah kuat, tambah `pacu`/`cloudfox` |
| C2 / shell | `havoc_*` (6) | [Sliver](https://github.com/BishopFox/sliver), [Metasploit](https://github.com/rapid7/metasploit-framework), [pwncat](https://github.com/calebstewart/pwncat), [socat](http://www.dest-unreach.org/socat/), [chisel](https://github.com/jpillora/chisel), [ligolo-ng](https://github.com/nicocha30/ligolo-ng) | hanya Havoc; tidak ada handler shell manual, tidak ada pivot | **prioritas 1**: handler shell + pivot (`manual_listener`, socat, chisel) |
| Privesc | belum ada yang khusus | [PEASS-ng](https://github.com/peass-ng/PEASS-ng), [GTFOBins](https://github.com/GTFOBins/GTFOBins.github.io), [linux-exploit-suggester](https://github.com/mzet-/linux-exploit-suggester) | enumerasi post-exploit | prioritas 4: tool `privesc_enum` yang menjalankan linpeas/winpeas dan mem-parse hasilnya |
| Reversing | `bin_*`, `ghidra_*`, `re_status` (12) | [Ghidra](https://github.com/NationalSecurityAgency/ghidra), [radare2](https://github.com/radareorg/radare2), [rizin](https://github.com/rizinorg/rizin), [pwntools](https://github.com/Gallopsled/pwntools), [angr](https://github.com/angr/angr), [pwndbg](https://github.com/pwndbg/pwndbg), [ropper](https://github.com/sashs/ropper) | simbolik eksekusi (angr), debugging interaktif | ringan: `bin_*` sudah lebar; tambah angr untuk path otomatis |
| Mobile | tidak ada | [MobSF](https://github.com/MobSF/Mobile-Security-Framework-MobSF), [jadx](https://github.com/skylot/jadx), [frida](https://github.com/frida/frida), [objection](https://github.com/sensepost/objection) | satu-satunya domain agen yang kosong total | prioritas 5: `mobile_operator` sudah ada agennya, tinggal tool |
| Wireless | agen saja | [aircrack-ng](https://github.com/aircrack-ng/aircrack-ng), [bettercap](https://github.com/bettercap/bettercap), [hcxtools](https://github.com/ZerBea/hcxtools), [wifite2](https://github.com/derv82/wifite2) | tool | rendah untuk remote engagement |
| Proxy | `proxy_*` (7) | [mitmproxy](https://github.com/mitmproxy/mitmproxy), [ZAP](https://github.com/zaproxy/zaproxy), Caido/Burp (non-OSS) | replay sudah ada; tidak ada intercept pasif | sedang |
| Payload | belum ada | [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings), [SecLists](https://github.com/danielmiessler/SecLists), [HackTricks](https://github.com/HackTricks-wiki/hacktricks), [GTFOBins](https://github.com/GTFOBins/GTFOBins.github.io) | library payload | **sudah ditambahkan**: `manual_payload` |
| Fuzzing | `fuzz_*` di research | [AFL++](https://github.com/AFLplusplus/AFLplusplus), [oss-fuzz](https://github.com/google/oss-fuzz) | harness sudah ada | cukup |

## Yang baru dipasang di commit ini

`tools/manual.py` — alur manual yang meniru `appsec_*` (discover → session → scan):

```
manual_open(target)                          sesi + baseline
manual_request(sid, method, path, ...)        request mentah, cookie persist, semua tercatat
manual_shell(sid, cmd)                       perintah lokal di direktori sesi
manual_listener(sid, port) / _poll / _send / _stop   tangkap shell balik, kirim perintah
manual_payload(kind, lhost, lport)           10 kategori payload
manual_note / manual_log / manual_close      transkrip -> laporan
```

MCP: dari 20 menjadi **31 tool** (`manual_*` 11). Diuji dengan target nyata
(`app.menvorainterasia.com/login` → 200) dan listener TCP lokal dua arah.

## Status setelah instalasi (8 Des 2026)

15/16 tool eksternal terpasang dan terdaftar di `manual_run` (daftar putih):

| Kategori | Tool | Lokasi |
|---|---|---|
| web | sqlmap, commix, XSStrike, SSTImap, dalfox, ffuf | `/usr/bin`, `/data/workspace/offsec-tools` |
| network | nmap, masscan | `/usr/bin` |
| pivot | chisel, ligolo-agent 0.9.3 | `offsec-tools/bin`, `offsec-tools/ligolo` |
| ad | certipy 5.1, netexec (nxc), impacket, Responder | `/data/venvs/offsec/bin`, Responder clone |
| privesc | linpeas, winPEASx64 | `offsec-tools/peass` |

Penambah MCP: `manual_tools`, `manual_run`, `privesc_enum` → total **34 tool**.
Uji nyata: `nmap -p 8765 127.0.0.1` dari dalam sesi menemukan port terbuka;
`sqlmap --help` exit 0; `privesc_enum` menjalankan linpeas (timeout 280 dtk,
output parsial tetap dianalisis: kredensial dan CVE terdeteksi).

Catatan: linpeas butuh beberapa menit di box ini; batas waktu default 300 dtk
dan hasil parsial tetap disimpan. MobSF belum dipasang (butuh Docker + DB
besar, disk tinggal ~7G, sementara ini tidak sepadan dengan frida saja yang
belum ada).

## Prioritas integrasi berikutnya

1. **Shell handling + pivot**: socat/chisel/ligolo-ng di atas `manual_listener`.
2. **Penguji injeksi sebagai proses**: sqlmap, commix, SSTImap, dalfox, XSStrike
   lewat `manual_shell`, bukan reimplementasi.
3. **AD eksekusi**: impacket, Certipy, NetExec, Responder.
4. **Privesc**: PEASS-ng + parsing hasil ke finding.
5. **Mobile**: MobSF + frida (satu-satunya domain yang kosong total).

Yang **tidak** perlu: framework penuh seperti Metasploit (Havoc + manual sudah
cukup), dashboard web, atau menyalin seluruh SecLists ke dalam repo.
