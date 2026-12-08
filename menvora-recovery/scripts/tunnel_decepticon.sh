#!/usr/bin/env bash
# Tunnel decepticon.<zone> -> http://127.0.0.1:8765  (Decepticon MCP server)
#
# Satu perintah, dua cara masuk:
#
#   A. punya API token akun Cloudflare yang memegang zone itu
#        ./tunnel_decepticon.sh --api-token <TOKEN> franshaxor.web.id [host]
#      (scope token: Account > Cloudflare Tunnel:Edit, Zone > DNS:Edit)
#
#   B. sudah bikin tunnel di dashboard Zero Trust lalu salin tokennya
#        ./tunnel_decepticon.sh --tunnel-token <TOKEN>
#
# Hasil: /etc/cloudflared/decepticon.env + service cloudflared-decepticon aktif.
set -euo pipefail

HOST_NAME="decepticon.franshaxor.web.id"
SERVICE="http://127.0.0.1:8765"
TUNNEL="decepticon"
API="https://api.cloudflare.com/client/v4"

die() { echo "error: $*" >&2; exit 1; }

cf() { # cf <method> <path> [json]
  local method=$1 path=$2 body=${3:-}
  if [ -n "$body" ]; then
    curl -sS -X "$method" "$API$path" -H "Authorization: Bearer $API_TOKEN" \
      -H "Content-Type: application/json" -d "$body"
  else
    curl -sS -X "$method" "$API$path" -H "Authorization: Bearer $API_TOKEN"
  fi
}

install_service() { # install_service <token>
  umask 077
  mkdir -p /etc/cloudflared
  printf 'TOKEN=%s\n' "$1" > /etc/cloudflared/decepticon.env
  cat > /etc/systemd/system/cloudflared-decepticon.service <<'UNIT'
[Unit]
Description=Cloudflare Tunnel for decepticon (Decepticon MCP)
After=network-online.target decepticon-mcp.service
Wants=network-online.target

[Service]
EnvironmentFile=/etc/cloudflared/decepticon.env
ExecStart=/bin/sh -c 'exec /usr/local/bin/cloudflared tunnel run --token "$TOKEN"'
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
UNIT
  systemctl daemon-reload
  systemctl enable --now cloudflared-decepticon >/dev/null
  systemctl restart cloudflared-decepticon
  sleep 4
  systemctl is-active cloudflared-decepticon
}

case "${1:-}" in
  --tunnel-token)
    [ -n "${2:-}" ] || die "--tunnel-token butuh nilai"
    install_service "$2"
    echo "hostname harus sudah diarahkan di dashboard ke $SERVICE"
    ;;
  --api-token)
    [ -n "${2:-}" ] || die "--api-token butuh nilai"
    API_TOKEN="$2"
    ZONE="${3:-franshaxor.web.id}"
    HOST_NAME="${4:-decepticon.$ZONE}"

    ZID=$(cf GET "/zones?name=$ZONE" | jq -r '.result[0].id // empty')
    [ -n "$ZID" ] || die "zone $ZONE tidak terlihat oleh token ini"
    ACC=$(cf GET "/zones/$ZID" | jq -r '.result.account.id')

    TID=$(cf GET "/accounts/$ACC/cfd_tunnel?name=$TUNNEL&is_deleted=false" \
          | jq -r '.result[0].id // empty')
    if [ -z "$TID" ]; then
      TID=$(cf POST "/accounts/$ACC/cfd_tunnel" \
            "{\"name\":\"$TUNNEL\",\"config_src\":\"cloudflare\"}" \
            | jq -r '.result.id')
      echo "tunnel dibuat: $TID"
    else
      echo "tunnel dipakai ulang: $TID"
    fi

    cf PUT "/accounts/$ACC/cfd_tunnel/$TID/configurations" \
      "{\"config\":{\"ingress\":[{\"hostname\":\"$HOST_NAME\",\"service\":\"$SERVICE\"},{\"service\":\"http_status:404\"}]}}" \
      >/dev/null

    if cf GET "/zones/$ZID/dns_records?name=$HOST_NAME" | jq -e '.result | length > 0' >/dev/null; then
      echo "DNS $HOST_NAME sudah ada"
    else
      cf POST "/zones/$ZID/dns_records" \
        "{\"type\":\"CNAME\",\"name\":\"$HOST_NAME\",\"content\":\"$TID.cfargotunnel.com\",\"proxied\":true}" \
        | jq -r '.success' >/dev/null && echo "DNS $HOST_NAME -> $TID.cfargotunnel.com"
    fi

    TOKEN=$(cf GET "/accounts/$ACC/cfd_tunnel/$TID/token" | jq -r '.result')
    [ -n "$TOKEN" ] && [ "$TOKEN" != null ] || die "gagal ambil tunnel token"
    install_service "$TOKEN"
    echo "https://$HOST_NAME -> $SERVICE"
    ;;
  *)
    sed -n '2,16p' "$0" | sed 's/^# \{0,1\}//'
    exit 1
    ;;
esac
