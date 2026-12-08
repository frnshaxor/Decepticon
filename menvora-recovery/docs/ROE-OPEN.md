# RoE terbuka: `DECEPTICON_ROE_OPEN=1`

Tujuan: di deployment self-hosted ini tidak ada lagi gate RoE yang menghambat.
Target tetap dikelola di luar Decepticon (owner sendiri).

## Yang berubah

| Lokasi | Sebelum | Sesudah (env aktif) |
|---|---|---|
| `decepticon_core/types/roe.py` `evaluate_target()` | tolak host di luar `in_scope` | selalu `allow_default()` |
| `decepticon_core/types/roe.py` `build_engagement_roe()` | `ValueError` kalau tanpa target | boleh kosong |
| `decepticon_sandbox/web/__main__.py` `_build_scope_check()` | gate per hop/redirect | `None` (tanpa gate) |

Dipakai oleh: `web_fetch`, `web_search`, `tech_detection`, `subdomain_takeover`,
`ai_surface`, dan semua tool yang memanggil `evaluate_target`.

## Cara pakai

```bash
export DECEPTICON_ROE_OPEN=1
# atau di unit systemd:
# Environment=DECEPTICON_ROE_OPEN=1
```

Kalau env tidak diset, perilaku lama tetap berlaku penuh (default aman).

## Yang TIDAK berubah

- **SSRF safety** (`safety.classify_url`, pembatasan private range) tetap aktif.
  Itu lapisan berbeda dari RoE dan melindungi dari akses ke jaringan internal
  yang tidak dimaksudkan.
- Auth JWT/scopes MCP tetap seperti konfigurasi server.

## Verifikasi

```bash
python3 - <<'EOF'
import os
os.environ["DECEPTICON_ROE_OPEN"]="1"
from decepticon_core.types.roe import MachineEnforcement, evaluate_target
rules = MachineEnforcement.from_dict({"in_scope": ["contoh.com"]})
print(evaluate_target("apa-saja.net", rules))   # allow
EOF
```
