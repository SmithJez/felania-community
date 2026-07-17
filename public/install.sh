#!/bin/sh
# SPDX-License-Identifier: MIT
set -eu

TOKEN="${1:-${FELANIA_TOKEN:-}}"
BASE_URL="${2:-${FELANIA_URL:-}}"
if [ "$(id -u)" -ne 0 ]; then echo "Run this installer as root" >&2; exit 1; fi
if [ -z "$BASE_URL" ] && [ -t 0 ]; then
  printf 'Felania server URL (https://felania.example): ' > /dev/tty
  IFS= read -r BASE_URL < /dev/tty || true
fi
BASE_URL="${BASE_URL%/}"
case "$BASE_URL" in
  https://*) ;;
  http://localhost:*|http://127.0.0.1:*) ;;
  http://*)
    [ "${FELANIA_ALLOW_INSECURE_HTTP:-false}" = "true" ] || {
      echo "Felania server URL must use HTTPS. Set FELANIA_ALLOW_INSECURE_HTTP=true only for an isolated evaluation network." >&2
      exit 1
    }
    ;;
  *) echo "A valid Felania server URL is required" >&2; exit 1 ;;
esac
if [ -z "$TOKEN" ] && [ -t 0 ]; then
  printf 'Felania device token: ' > /dev/tty
  stty -echo < /dev/tty 2>/dev/null || true
  IFS= read -r TOKEN < /dev/tty || true
  stty echo < /dev/tty 2>/dev/null || true
  printf '\n' > /dev/tty
fi
if [ -z "$TOKEN" ]; then echo "A Felania device token is required" >&2; exit 1; fi
case "$TOKEN" in fle_*) ;; *) echo "Invalid Felania device token" >&2; exit 1 ;; esac

install_dependencies() {
  missing=""
  command -v curl >/dev/null 2>&1 || missing="$missing curl"
  command -v jq >/dev/null 2>&1 || missing="$missing jq"
  [ -z "$missing" ] && return
  if command -v apt-get >/dev/null 2>&1; then apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq $missing
  elif command -v apk >/dev/null 2>&1; then apk add --no-cache $missing
  elif command -v opkg >/dev/null 2>&1; then opkg update && opkg install $missing
  elif command -v dnf >/dev/null 2>&1; then dnf install -y $missing
  elif command -v yum >/dev/null 2>&1; then yum install -y $missing
  else echo "Install curl and jq, then run this command again" >&2; exit 1; fi
}

install_dependencies
auth_config="$(mktemp)"
chmod 0600 "$auth_config"
printf 'header = "Authorization: Bearer %s"\n' "$TOKEN" > "$auth_config"
trap 'rm -f "$auth_config"' EXIT
echo "Verifying device identity..."
manifest="$(curl --config "$auth_config" -fsS --connect-timeout 10 --max-time 20 "$BASE_URL/api/v1/agent/config")"
rm -f "$auth_config"
trap - EXIT
expected_sha="$(printf '%s' "$manifest" | jq -r '.agentUpdate.sha256 // empty')"
expected_version="$(printf '%s' "$manifest" | jq -r '.agentUpdate.version // empty')"
download_path="$(printf '%s' "$manifest" | jq -r '.agentUpdate.path // empty')"
[ "$download_path" = "/downloads/felania-agent.sh" ] || { echo "Agent download path was rejected" >&2; exit 1; }
printf '%s' "$expected_sha" | grep -Eq '^[a-f0-9]{64}$' || { echo "Agent checksum was rejected" >&2; exit 1; }

candidate="$(mktemp)"
trap 'rm -f "$candidate"' EXIT
curl -fsS --connect-timeout 10 --max-time 60 "$BASE_URL$download_path" -o "$candidate"
if command -v sha256sum >/dev/null 2>&1; then actual_sha="$(sha256sum "$candidate" | awk '{print $1}')"
elif command -v openssl >/dev/null 2>&1; then actual_sha="$(openssl dgst -sha256 "$candidate" | awk '{print $NF}')"
else echo "A SHA-256 utility is required" >&2; exit 1; fi
candidate_version="$(sed -n 's/^AGENT_VERSION="\([^"]*\)"/\1/p' "$candidate" | head -1)"
[ "$actual_sha" = "$expected_sha" ] && [ "$candidate_version" = "$expected_version" ] && sh -n "$candidate" || { echo "Agent verification failed" >&2; exit 1; }

heartbeat_interval="$(sed -n 's/^FELANIA_INTERVAL=//p' /etc/felania-agent.env 2>/dev/null | head -1 || true)"
command_interval="$(sed -n 's/^FELANIA_COMMAND_INTERVAL=//p' /etc/felania-agent.env 2>/dev/null | head -1 || true)"
update_interval="$(sed -n 's/^FELANIA_UPDATE_INTERVAL=//p' /etc/felania-agent.env 2>/dev/null | head -1 || true)"
health_timeout="$(sed -n 's/^FELANIA_UPDATE_HEALTH_TIMEOUT=//p' /etc/felania-agent.env 2>/dev/null | head -1 || true)"
case "$heartbeat_interval" in ''|*[!0-9]*) heartbeat_interval=30 ;; esac
case "$command_interval" in ''|*[!0-9]*) command_interval=10 ;; esac
case "$update_interval" in ''|*[!0-9]*) update_interval=21600 ;; esac
case "$health_timeout" in ''|*[!0-9]*) health_timeout=120 ;; esac

install -d -m 0755 /usr/local/lib/felania /etc/felania /var/lib/felania-agent
if [ -x /usr/local/lib/felania/felania-agent-current ]; then
  install -m 0755 /usr/local/lib/felania/felania-agent-current /usr/local/lib/felania/felania-agent-previous.new
  mv -f /usr/local/lib/felania/felania-agent-previous.new /usr/local/lib/felania/felania-agent-previous
elif [ -x /usr/local/lib/felania/felania-agent ] && ! grep -q '^FELANIA_UPDATE_RUNNER=1$' /usr/local/lib/felania/felania-agent 2>/dev/null; then
  install -m 0755 /usr/local/lib/felania/felania-agent /usr/local/lib/felania/felania-agent-previous.new
  mv -f /usr/local/lib/felania/felania-agent-previous.new /usr/local/lib/felania/felania-agent-previous
fi
install -m 0755 "$candidate" /usr/local/lib/felania/felania-agent-current.new
mv -f /usr/local/lib/felania/felania-agent-current.new /usr/local/lib/felania/felania-agent-current
rm -f "$candidate"
trap - EXIT

umask 077
printf 'FELANIA_URL=%s\nFELANIA_TOKEN=%s\nFELANIA_INTERVAL=%s\nFELANIA_COMMAND_INTERVAL=%s\nFELANIA_UPDATE_INTERVAL=%s\nFELANIA_UPDATE_HEALTH_TIMEOUT=%s\nFELANIA_AGENT_PATH=/usr/local/lib/felania/felania-agent-current\n' "$BASE_URL" "$TOKEN" "$heartbeat_interval" "$command_interval" "$update_interval" "$health_timeout" > /etc/felania-agent.env
chmod 0600 /etc/felania-agent.env
/usr/local/lib/felania/felania-agent-current --install-runner
if [ -x /usr/local/lib/felania/felania-agent-previous ]; then
  printf '%s|%s|%s\n' "$expected_version" "$expected_sha" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > /var/lib/felania-agent/update-pending
  printf 'pending|%s|%s\n' "$expected_version" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > /var/lib/felania-agent/last-update
else
  rm -f /var/lib/felania-agent/update-pending
fi

if command -v systemctl >/dev/null 2>&1; then
  cat > /etc/systemd/system/felania-agent.service <<'SERVICE'
[Unit]
Description=Felania Edge Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/lib/felania/felania-agent
Restart=always
RestartSec=10
User=root
NoNewPrivileges=false

[Install]
WantedBy=multi-user.target
SERVICE
  systemctl daemon-reload
  systemctl enable felania-agent
  systemctl restart felania-agent
elif [ -d /etc/init.d ] && [ -x /sbin/procd ] && [ -f /etc/rc.common ]; then
  cat > /etc/init.d/felania-agent <<'SERVICE'
#!/bin/sh /etc/rc.common
USE_PROCD=1
START=95
start_service() {
  procd_open_instance
  procd_set_param command /usr/local/lib/felania/felania-agent
  procd_set_param respawn 3600 5 5
  procd_close_instance
}
SERVICE
  chmod 0755 /etc/init.d/felania-agent
  /etc/init.d/felania-agent enable
  /etc/init.d/felania-agent restart
else
  echo "No supported service manager found. Run /usr/local/lib/felania/felania-agent from your process supervisor." >&2
  exit 1
fi

echo "Felania agent installed. The device will appear online within one minute."
