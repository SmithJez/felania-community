#!/bin/sh
# SPDX-License-Identifier: MIT
set -u

CONFIG_FILE="${FELANIA_CONFIG:-/etc/felania-agent.env}"
AGENT_VERSION="1.8.0"
RUNNER_PATH="/usr/local/lib/felania/felania-agent"
CURRENT_PATH="/usr/local/lib/felania/felania-agent-current"
PREVIOUS_PATH="/usr/local/lib/felania/felania-agent-previous"
UPDATE_STATE_DIR="/var/lib/felania-agent"
PENDING_FILE="$UPDATE_STATE_DIR/update-pending"
LAST_UPDATE_FILE="$UPDATE_STATE_DIR/last-update"

log() { printf '%s %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*"; }

write_update_runner() {
  install -d -m 0755 /usr/local/lib/felania "$UPDATE_STATE_DIR"
  runner_tmp="$(mktemp)"
  cat > "$runner_tmp" <<'RUNNER'
#!/bin/sh
set -u
FELANIA_UPDATE_RUNNER=1
CONFIG_FILE="${FELANIA_CONFIG:-/etc/felania-agent.env}"
CURRENT_PATH="/usr/local/lib/felania/felania-agent-current"
PREVIOUS_PATH="/usr/local/lib/felania/felania-agent-previous"
STATE_DIR="/var/lib/felania-agent"
PENDING_FILE="$STATE_DIR/update-pending"
LAST_UPDATE_FILE="$STATE_DIR/last-update"
HEALTH_TIMEOUT="${FELANIA_UPDATE_HEALTH_TIMEOUT:-120}"
[ -r "$CONFIG_FILE" ] && . "$CONFIG_FILE"
HEALTH_TIMEOUT="${FELANIA_UPDATE_HEALTH_TIMEOUT:-$HEALTH_TIMEOUT}"
case "$HEALTH_TIMEOUT" in ''|*[!0-9]*) HEALTH_TIMEOUT=120 ;; esac
[ "$HEALTH_TIMEOUT" -ge 10 ] || HEALTH_TIMEOUT=10
log() { printf '%s %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*"; }
restore_previous() {
  reason="$1"
  if [ ! -x "$PREVIOUS_PATH" ]; then
    log "Update failed ($reason), but no previous agent is available"
    rm -f "$PENDING_FILE"
    exec "$CURRENT_PATH"
  fi
  install -m 0755 "$PREVIOUS_PATH" "$CURRENT_PATH.rollback"
  mv -f "$CURRENT_PATH.rollback" "$CURRENT_PATH"
  printf 'rolled_back|%s|%s\n' "$reason" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > "$LAST_UPDATE_FILE"
  rm -f "$PENDING_FILE"
  log "Agent update rolled back: $reason"
  exec "$CURRENT_PATH"
}
install -d -m 0755 "$STATE_DIR"
if [ ! -x "$CURRENT_PATH" ]; then
  [ -x "$PREVIOUS_PATH" ] || { log "No runnable Felania agent found"; exit 1; }
  restore_previous missing_current
fi
if [ ! -f "$PENDING_FILE" ]; then exec "$CURRENT_PATH"; fi
if [ ! -x "$PREVIOUS_PATH" ]; then
  log "Pending update has no rollback slot; running current agent without guard"
  rm -f "$PENDING_FILE"
  exec "$CURRENT_PATH"
fi
"$CURRENT_PATH" &
child=$!
trap 'kill "$child" 2>/dev/null || true; wait "$child" 2>/dev/null || true; exit 0' INT TERM HUP
elapsed=0
while kill -0 "$child" 2>/dev/null; do
  if [ ! -f "$PENDING_FILE" ]; then
    wait "$child"
    exit $?
  fi
  if [ "$elapsed" -ge "$HEALTH_TIMEOUT" ]; then
    kill "$child" 2>/dev/null || true
    wait "$child" 2>/dev/null || true
    restore_previous health_timeout
  fi
  sleep 2
  elapsed=$((elapsed+2))
done
wait "$child"
status=$?
[ -f "$PENDING_FILE" ] && restore_previous "agent_exit_$status"
exit "$status"
RUNNER
  install -m 0755 "$runner_tmp" "$RUNNER_PATH.new"
  mv -f "$RUNNER_PATH.new" "$RUNNER_PATH"
  rm -f "$runner_tmp"
}

if [ "${1:-}" = "--install-runner" ]; then
  write_update_runner
  exit 0
fi

if [ ! -r "$CONFIG_FILE" ]; then
  log "Configuration not found: $CONFIG_FILE"
  exit 1
fi

# shellcheck disable=SC1090
. "$CONFIG_FILE"
: "${FELANIA_URL:?FELANIA_URL is required}"
: "${FELANIA_TOKEN:?FELANIA_TOKEN is required}"
FELANIA_INTERVAL="${FELANIA_INTERVAL:-30}"
FELANIA_COMMAND_INTERVAL="${FELANIA_COMMAND_INTERVAL:-10}"
FELANIA_UPDATE_INTERVAL="${FELANIA_UPDATE_INTERVAL:-21600}"
FELANIA_AGENT_PATH="$CURRENT_PATH"
CURL_AUTH_CONFIG="/var/lib/felania-agent/curl-auth.conf"
umask 077
auth_config_new="${CURL_AUTH_CONFIG}.new"
printf 'header = "Authorization: Bearer %s"\n' "$FELANIA_TOKEN" > "$auth_config_new"
chmod 0600 "$auth_config_new"
mv -f "$auth_config_new" "$CURL_AUTH_CONFIG"
case "$FELANIA_UPDATE_INTERVAL" in ''|*[!0-9]*) FELANIA_UPDATE_INTERVAL=21600 ;; esac
[ "$FELANIA_UPDATE_INTERVAL" -ge 300 ] || FELANIA_UPDATE_INTERVAL=300

ensure_update_guard() {
  [ "${FELANIA_DISABLE_GUARD_BOOTSTRAP:-false}" = "true" ] && return 0
  if [ -x "$RUNNER_PATH" ] && grep -q '^FELANIA_UPDATE_RUNNER=1$' "$RUNNER_PATH" 2>/dev/null && [ -x "$CURRENT_PATH" ]; then return 0; fi
  install -d -m 0755 /usr/local/lib/felania "$UPDATE_STATE_DIR"
  install -m 0755 "$0" "$CURRENT_PATH.new"
  mv -f "$CURRENT_PATH.new" "$CURRENT_PATH"
  write_update_runner
  if grep -q '^FELANIA_AGENT_PATH=' "$CONFIG_FILE"; then
    sed -i 's|^FELANIA_AGENT_PATH=.*|FELANIA_AGENT_PATH=/usr/local/lib/felania/felania-agent-current|' "$CONFIG_FILE"
  else
    printf 'FELANIA_AGENT_PATH=/usr/local/lib/felania/felania-agent-current\n' >> "$CONFIG_FILE"
  fi
  log "Installed guarded update runner; restarting agent"
  exit 0
}
ensure_update_guard

api() {
  method="$1"; endpoint="$2"; body="${3:-}"
  if [ -n "$body" ]; then
    curl --config "$CURL_AUTH_CONFIG" -fsS --connect-timeout 8 --max-time 20 -X "$method" "$FELANIA_URL$endpoint" \
      -H "Content-Type: application/json" -d "$body"
  else
    curl --config "$CURL_AUTH_CONFIG" -fsS --connect-timeout 8 --max-time 20 -X "$method" "$FELANIA_URL$endpoint"
  fi
}

sha256_file() {
  file="$1"
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$file" | awk '{print $1}'
  elif command -v openssl >/dev/null 2>&1; then openssl dgst -sha256 "$file" | awk '{print $NF}'
  else return 1; fi
}

check_for_update() {
  force="${1:-false}"
  [ ! -f "$PENDING_FILE" ] || { log "An agent update is already pending health confirmation"; return 0; }
  manifest="$(api GET /api/v1/agent/config)" || { log "Agent update manifest unavailable"; return 1; }
  latest="$(printf '%s' "$manifest" | jq -r '.agentUpdate.version // empty')"
  expected_sha="$(printf '%s' "$manifest" | jq -r '.agentUpdate.sha256 // empty')"
  download_path="$(printf '%s' "$manifest" | jq -r '.agentUpdate.path // empty')"
  update_mode="$(printf '%s' "$manifest" | jq -r '.agentUpdate.mode // "manual"')"
  if [ "$force" != "true" ] && [ "$update_mode" != "automatic" ]; then return 0; fi
  [ "$download_path" = "/downloads/felania-agent.sh" ] || { log "Agent update path rejected"; return 1; }
  printf '%s' "$expected_sha" | grep -Eq '^[a-f0-9]{64}$' || { log "Agent update checksum rejected"; return 1; }
  [ -n "$latest" ] || { log "Agent update version missing"; return 1; }
  [ "$latest" != "$AGENT_VERSION" ] || { [ "$force" = "true" ] && log "Agent is already at version $AGENT_VERSION"; return 0; }
  grep -q '^FELANIA_UPDATE_RUNNER=1$' "$RUNNER_PATH" 2>/dev/null || { log "Guarded runner is missing; refusing in-place update"; return 1; }

  candidate="$(mktemp)"
  if ! curl -fsS --connect-timeout 10 --max-time 60 "$FELANIA_URL$download_path" -o "$candidate"; then
    rm -f "$candidate"; log "Agent update download failed"; return 1
  fi
  actual_sha="$(sha256_file "$candidate" || true)"
  candidate_version="$(sed -n 's/^AGENT_VERSION="\([^"]*\)"/\1/p' "$candidate" | head -1)"
  if [ "$actual_sha" != "$expected_sha" ] || [ "$candidate_version" != "$latest" ] || ! sh -n "$candidate"; then
    rm -f "$candidate"; log "Agent update verification failed"; return 1
  fi

  install -d -m 0755 "$UPDATE_STATE_DIR"
  if ! install -m 0755 "$CURRENT_PATH" "$PREVIOUS_PATH.new" || ! mv -f "$PREVIOUS_PATH.new" "$PREVIOUS_PATH"; then
    rm -f "$candidate" "$PREVIOUS_PATH.new"; log "Could not create rollback slot"; return 1
  fi
  if ! install -m 0755 "$candidate" "$CURRENT_PATH.new"; then
    rm -f "$candidate" "$CURRENT_PATH.new"; log "Agent update staging failed"; return 1
  fi
  umask 077
  printf '%s|%s|%s\n' "$latest" "$expected_sha" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > "$PENDING_FILE.new"
  mv -f "$PENDING_FILE.new" "$PENDING_FILE"
  if ! mv -f "$CURRENT_PATH.new" "$CURRENT_PATH"; then
    rm -f "$candidate" "$CURRENT_PATH.new" "$PENDING_FILE"; log "Agent update activation failed"; return 1
  fi
  printf 'pending|%s|%s\n' "$latest" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > "$LAST_UPDATE_FILE"
  rm -f "$candidate"
  log "Agent $latest staged; guarded health validation will begin"
  exit 0
}

confirm_pending_update() {
  [ -f "$PENDING_FILE" ] || return 0
  pending_version="$(cut -d'|' -f1 "$PENDING_FILE" 2>/dev/null || true)"
  [ "$pending_version" = "$AGENT_VERSION" ] || return 0
  printf 'confirmed|%s|%s\n' "$AGENT_VERSION" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > "$LAST_UPDATE_FILE"
  rm -f "$PENDING_FILE"
  log "Agent update $AGENT_VERSION confirmed healthy"
}

cpu_usage() {
  read_cpu() { awk '/^cpu / {print ($2+$3+$4+$5+$6+$7+$8),$5}' /proc/stat; }
  set -- $(read_cpu); total1="$1"; idle1="$2"
  sleep 1
  set -- $(read_cpu); total2="$1"; idle2="$2"
  awk -v t1="$total1" -v i1="$idle1" -v t2="$total2" -v i2="$idle2" 'BEGIN { d=t2-t1; if(d<=0) print 0; else printf "%.1f", 100*(d-(i2-i1))/d }'
}

memory_usage() { awk '/MemTotal:/ {t=$2} /MemAvailable:/ {a=$2} END {if(t>0) printf "%.1f", 100*(t-a)/t; else print 0}' /proc/meminfo; }
disk_usage() { df -P / 2>/dev/null | awk 'NR==2 {gsub("%","",$5); print $5+0}'; }
rssi_value() {
  if command -v iw >/dev/null 2>&1; then
    iw dev 2>/dev/null | awk '/Interface/ {iface=$2; exit}' | while read -r iface; do iw dev "$iface" link 2>/dev/null | awk '/signal:/ {print int($2); exit}'; done
  fi
}

send_heartbeat() {
  cpu="$(cpu_usage)"; memory="$(memory_usage)"; disk="$(disk_usage)"; rssi="$(rssi_value || true)"
  latency=0
  host="$(hostname 2>/dev/null || echo unknown)"
  kernel="$(uname -sr 2>/dev/null || echo unknown)"
  architecture="$(uname -m 2>/dev/null || echo unknown)"
  case "$architecture" in
    x86_64) container_platform="linux/amd64" ;;
    aarch64|arm64) container_platform="linux/arm64" ;;
    armv7*) container_platform="linux/arm/v7" ;;
    armv6*) container_platform="linux/arm/v6" ;;
    i386|i486|i586|i686) container_platform="linux/386" ;;
    *) container_platform="linux/$architecture" ;;
  esac
  os="$(awk -F= '/^PRETTY_NAME=/ {gsub(/\"/,"",$2); print $2}' /etc/os-release 2>/dev/null || true)"
  uptime_seconds="$(awk '{print int($1)}' /proc/uptime 2>/dev/null || echo 0)"
  load_average="$(awk '{print $1" "$2" "$3}' /proc/loadavg 2>/dev/null || true)"
  ipv4="$(ip -o -4 addr show scope global 2>/dev/null | awk '{print $4}' | paste -sd, - || true)"
  [ -n "$ipv4" ] || ipv4="$(hostname -I 2>/dev/null | awk '{$1=$1; print}' || true)"
  update_state="$(cut -d'|' -f1 "$LAST_UPDATE_FILE" 2>/dev/null | head -1 || true)"
  [ -n "$update_state" ] || update_state="ready"
  workloads="$(find /opt/felania/apps -mindepth 2 -maxdepth 2 -name .felania-current -type f 2>/dev/null | while read -r state_file; do app_dir="$(dirname "$state_file")"; printf '%s:%s\n' "$(basename "$app_dir")" "$(head -1 "$state_file")"; done | paste -sd, - || true)"
  workload_states="$(find /opt/felania/apps -mindepth 2 -maxdepth 2 -name .felania-current -type f 2>/dev/null | while read -r current_file; do app_dir="$(dirname "$current_file")"; lifecycle_state="$(head -1 "$app_dir/.felania-state" 2>/dev/null || true)"; case "$lifecycle_state" in running|stopped|uninstalled) ;; *) lifecycle_state=running ;; esac; printf '%s:%s\n' "$(basename "$app_dir")" "$lifecycle_state"; done | paste -sd, - || true)"
  payload="$(jq -cn \
    --arg version "$AGENT_VERSION" --arg host "$host" --arg kernel "$kernel" --arg os "$os" --arg architecture "$architecture" --arg containerPlatform "$container_platform" --arg load "$load_average" --arg ipv4 "$ipv4" \
    --arg updateState "$update_state" --arg workloads "$workloads" --arg workloadStates "$workload_states" --argjson cpu "${cpu:-0}" --argjson memory "${memory:-0}" --argjson disk "${disk:-0}" \
    --argjson latency "${latency:-0}" --argjson uptime "${uptime_seconds:-0}" --arg rssi "${rssi:-}" \
    '{status:"online",version:$version,metrics:{cpu:$cpu,memory:$memory,disk:$disk,latency:$latency},metadata:{hostname:$host,kernel:$kernel,os:$os,platform:"linux",architecture:$architecture,containerPlatform:$containerPlatform,uptimeSeconds:$uptime,loadAverage:$load,ipv4:$ipv4,updateGuard:"runner-1",updateState:$updateState,workloads:$workloads,workloadStates:$workloadStates}} | if $rssi != "" then .metrics.rssi=($rssi|tonumber) else . end')"
  api POST /api/v1/ingest/heartbeat "$payload" >/dev/null
}

complete_command() {
  command_id="$1"; success="$2"; result="$3"; error="$4"
  body="$(jq -cn --argjson success "$success" --arg result "$result" --arg error "$error" '{success:$success,result:$result,error:$error}')"
  api POST "/api/v1/agent/commands/$command_id/complete" "$body" >/dev/null
}

compose_command() {
  if docker compose version >/dev/null 2>&1; then docker compose "$@"
  elif command -v docker-compose >/dev/null 2>&1; then docker-compose "$@"
  else return 127; fi
}

compose_command_timed() {
  timeout_seconds="$1"; shift
  if ! command -v timeout >/dev/null 2>&1; then compose_command "$@"; return $?; fi
  if docker compose version >/dev/null 2>&1; then timeout "$timeout_seconds" docker compose "$@"
  elif command -v docker-compose >/dev/null 2>&1; then timeout "$timeout_seconds" docker-compose "$@"
  else return 127; fi
}

compose_release_command() {
  compose_file="$1"; project="$2"; shift 2
  env_file="$(dirname "$compose_file")/.env"
  if [ -f "$env_file" ]; then compose_command --env-file "$env_file" -p "$project" -f "$compose_file" "$@"
  else compose_command -p "$project" -f "$compose_file" "$@"; fi
}

compose_release_command_timed() {
  timeout_seconds="$1"; compose_file="$2"; project="$3"; shift 3
  env_file="$(dirname "$compose_file")/.env"
  if [ -f "$env_file" ]; then compose_command_timed "$timeout_seconds" --env-file "$env_file" -p "$project" -f "$compose_file" "$@"
  else compose_command_timed "$timeout_seconds" -p "$project" -f "$compose_file" "$@"; fi
}

compose_is_healthy() {
  compose_file="$1"; project="$2"; health_type="$3"; health_target="$4"
  all_count="$(compose_release_command "$compose_file" "$project" ps -q 2>/dev/null | grep -c . || true)"
  running_count="$(compose_release_command "$compose_file" "$project" ps --status running -q 2>/dev/null | grep -c . || true)"
  [ "$all_count" -gt 0 ] && [ "$running_count" -eq "$all_count" ] || return 1
  for container_id in $(compose_release_command "$compose_file" "$project" ps -q 2>/dev/null); do
    container_health="$(docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' "$container_id" 2>/dev/null || echo unhealthy)"
    [ "$container_health" = "none" ] || [ "$container_health" = "healthy" ] || return 1
  done
  if [ "$health_type" = "http" ]; then curl -fsS --connect-timeout 3 --max-time 5 "$health_target" >/dev/null || return 1; fi
  return 0
}

wait_for_compose_health() {
  compose_file="$1"; project="$2"; health_type="$3"; health_target="$4"; timeout_seconds="$5"
  deadline=$(( $(date +%s) + timeout_seconds ))
  while [ "$(date +%s)" -lt "$deadline" ]; do
    compose_is_healthy "$compose_file" "$project" "$health_type" "$health_target" && return 0
    sleep 3
  done
  return 1
}

deploy_release() {
  response="$1"
  command_id="$(printf '%s' "$response" | jq -r '.command.id')"
  application_slug="$(printf '%s' "$response" | jq -r '.command.payload.applicationSlug // empty')"
  version="$(printf '%s' "$response" | jq -r '.command.payload.version // empty')"
  compose_sha="$(printf '%s' "$response" | jq -r '.command.payload.composeSha256 // empty')"
  health_type="$(printf '%s' "$response" | jq -r '.command.payload.healthType // "compose"')"
  health_target="$(printf '%s' "$response" | jq -r '.command.payload.healthTarget // empty')"
  health_timeout="$(printf '%s' "$response" | jq -r '.command.payload.healthTimeout // 90')"
  if ! printf '%s' "$application_slug" | grep -Eq '^[a-z0-9][a-z0-9-]{0,47}$' || ! printf '%s' "$version" | grep -Eq '^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$'; then
    complete_command "$command_id" false "" "Release identity was rejected"; return 0
  fi
  printf '%s' "$compose_sha" | grep -Eq '^[a-f0-9]{64}$' || { complete_command "$command_id" false "" "Release checksum was rejected"; return 0; }
  if [ "$health_type" = "http" ]; then
    printf '%s' "$health_target" | grep -Eq '^https?://(localhost|127\.0\.0\.1|\[::1\])(:[0-9]{1,5})?(/.*)?$' || { complete_command "$command_id" false "" "Health URL was rejected"; return 0; }
  elif [ "$health_type" != "compose" ]; then complete_command "$command_id" false "" "Health check type was rejected"; return 0; fi
  case "$health_timeout" in ''|*[!0-9]*) health_timeout=90 ;; esac
  [ "$health_timeout" -ge 15 ] || health_timeout=15
  [ "$health_timeout" -le 300 ] || health_timeout=300
  command -v docker >/dev/null 2>&1 || { complete_command "$command_id" false "" "Docker is not installed on this device"; return 0; }
  compose_command version >/dev/null 2>&1 || { complete_command "$command_id" false "" "Docker Compose v2 or docker-compose is required"; return 0; }

  app_dir="/opt/felania/apps/$application_slug"
  release_dir="$app_dir/releases/$version"
  deploy_config="$(mktemp)"
  chmod 0600 "$deploy_config"
  if ! api GET "/api/v1/agent/commands/$command_id/deploy-config" > "$deploy_config"; then
    rm -f "$deploy_config"; complete_command "$command_id" false "" "Protected deployment configuration could not be retrieved"; return 0
  fi
  if ! jq -e '((.environment|type)=="object") and (all(.environment|keys[]; test("^[A-Z][A-Z0-9_]{1,63}$"))) and (.registry==null or (((.registry.host|type)=="string") and ((.registry.username|type)=="string") and ((.registry.password|type)=="string")))' "$deploy_config" >/dev/null 2>&1; then
    rm -f "$deploy_config"; complete_command "$command_id" false "" "Protected deployment configuration was rejected"; return 0
  fi
  env_candidate="$(mktemp)"
  chmod 0600 "$env_candidate"
  jq -r '.environment | to_entries[] | "\(.key)=\(.value|@json)"' "$deploy_config" > "$env_candidate"
  candidate="$(mktemp)"
  printf '%s' "$response" | jq -j '.command.payload.composeYaml' > "$candidate"
  actual_sha="$(sha256_file "$candidate" || true)"
  if [ "$actual_sha" != "$compose_sha" ]; then rm -f "$candidate" "$env_candidate" "$deploy_config"; complete_command "$command_id" false "" "Release checksum verification failed"; return 0; fi
  if ! compose_command --env-file "$env_candidate" -p "felania_$application_slug" -f "$candidate" config -q >/dev/null 2>&1; then
    rm -f "$candidate" "$env_candidate" "$deploy_config"; complete_command "$command_id" false "" "Docker Compose validation failed"; return 0
  fi
  install -d -m 0700 "$release_dir"
  install -m 0600 "$candidate" "$release_dir/compose.yml.new"
  install -m 0600 "$env_candidate" "$release_dir/.env.new"
  mv -f "$release_dir/compose.yml.new" "$release_dir/compose.yml"
  mv -f "$release_dir/.env.new" "$release_dir/.env"
  rm -f "$candidate" "$env_candidate"

  current_version="$(head -1 "$app_dir/.felania-current" 2>/dev/null || true)"
  previous_compose=""
  if [ -n "$current_version" ] && [ -f "$app_dir/releases/$current_version/compose.yml" ]; then previous_compose="$app_dir/releases/$current_version/compose.yml"; fi
  deploy_log="$(mktemp)"
  registry_config=""
  registry_host="$(jq -r '.registry.host // empty' "$deploy_config")"
  if [ -n "$registry_host" ]; then
    case "$registry_host" in -*|*..*) rm -f "$deploy_config" "$deploy_log"; complete_command "$command_id" false "" "Registry host was rejected"; return 0 ;; esac
    printf '%s' "$registry_host" | grep -Eq '^[a-z0-9.-]+(:[0-9]{1,5})?$' || { rm -f "$deploy_config" "$deploy_log"; complete_command "$command_id" false "" "Registry host was rejected"; return 0; }
    registry_username="$(jq -r '.registry.username' "$deploy_config")"
    registry_config="$(mktemp -d)"
    chmod 0700 "$registry_config"
    if ! jq -j '.registry.password' "$deploy_config" | (export DOCKER_CONFIG="$registry_config"; docker login "$registry_host" --username "$registry_username" --password-stdin >/dev/null 2>&1); then
      rm -rf "$registry_config"; rm -f "$deploy_config" "$deploy_log"; complete_command "$command_id" false "" "Private registry authentication failed"; return 0
    fi
  fi
  rm -f "$deploy_config"
  pull_failed=false
  if [ -n "$registry_config" ]; then
    (export DOCKER_CONFIG="$registry_config"; compose_release_command_timed 600 "$release_dir/compose.yml" "felania_$application_slug" pull) >"$deploy_log" 2>&1 || pull_failed=true
    rm -rf "$registry_config"
  else
    compose_release_command_timed 600 "$release_dir/compose.yml" "felania_$application_slug" pull >"$deploy_log" 2>&1 || pull_failed=true
  fi
  if [ "$pull_failed" = true ] || ! compose_release_command_timed 300 "$release_dir/compose.yml" "felania_$application_slug" up -d --remove-orphans >>"$deploy_log" 2>&1; then
    if [ -n "$previous_compose" ]; then compose_release_command_timed 300 "$previous_compose" "felania_$application_slug" up -d --remove-orphans >>"$deploy_log" 2>&1 || true; fi
    error_output="$(tail -c 1800 "$deploy_log")"; rm -f "$deploy_log"
    complete_command "$command_id" false "" "Deployment failed and previous release was restored: $error_output"; return 0
  fi
  if ! wait_for_compose_health "$release_dir/compose.yml" "felania_$application_slug" "$health_type" "$health_target" "$health_timeout"; then
    if [ -n "$previous_compose" ]; then
      compose_release_command_timed 300 "$previous_compose" "felania_$application_slug" up -d --remove-orphans >>"$deploy_log" 2>&1 || true
    else
      compose_release_command_timed 300 "$release_dir/compose.yml" "felania_$application_slug" down >>"$deploy_log" 2>&1 || true
    fi
    error_output="$(tail -c 1800 "$deploy_log")"; rm -f "$deploy_log"
    complete_command "$command_id" false "" "Health validation failed; previous release restored. $error_output"; return 0
  fi
  if [ -n "$current_version" ] && [ "$current_version" != "$version" ]; then
    printf '%s\n' "$current_version" > "$app_dir/.felania-previous.new"; mv -f "$app_dir/.felania-previous.new" "$app_dir/.felania-previous"
  elif [ -z "$current_version" ]; then
    printf '%s\n' '__absent__' > "$app_dir/.felania-previous.new"; mv -f "$app_dir/.felania-previous.new" "$app_dir/.felania-previous"
  fi
  printf '%s\n' "$version" > "$app_dir/.felania-current.new"; mv -f "$app_dir/.felania-current.new" "$app_dir/.felania-current"
  printf '%s\n' 'running' > "$app_dir/.felania-state.new"; mv -f "$app_dir/.felania-state.new" "$app_dir/.felania-state"
  output="$(tail -c 12000 "$deploy_log")"; rm -f "$deploy_log"
  complete_command "$command_id" true "Release $application_slug:$version is healthy.\n$output" ""
}

rollback_release() {
  response="$1"
  command_id="$(printf '%s' "$response" | jq -r '.command.id')"
  application_slug="$(printf '%s' "$response" | jq -r '.command.payload.applicationSlug // empty')"
  if ! printf '%s' "$application_slug" | grep -Eq '^[a-z0-9][a-z0-9-]{0,47}$'; then complete_command "$command_id" false "" "Application identity was rejected"; return 0; fi
  app_dir="/opt/felania/apps/$application_slug"
  current_version="$(head -1 "$app_dir/.felania-current" 2>/dev/null || true)"
  previous_version="$(head -1 "$app_dir/.felania-previous" 2>/dev/null || true)"
  if [ "$previous_version" = "__absent__" ]; then
    current_compose="$app_dir/releases/$current_version/compose.yml"
    [ -n "$current_version" ] && [ -f "$current_compose" ] || { complete_command "$command_id" false "" "Current release state is incomplete"; return 0; }
    rollback_log="$(mktemp)"
    if ! compose_release_command_timed 300 "$current_compose" "felania_$application_slug" down >"$rollback_log" 2>&1; then error_output="$(tail -c 1800 "$rollback_log")"; rm -f "$rollback_log"; complete_command "$command_id" false "" "Rollback failed: $error_output"; return 0; fi
    rm -f "$app_dir/.felania-current" "$app_dir/.felania-previous" "$app_dir/.felania-state"
    output="$(tail -c 12000 "$rollback_log")"; rm -f "$rollback_log"
    complete_command "$command_id" true "Rolled back $application_slug by removing its first release.\n$output" ""; return 0
  fi
  previous_compose="$app_dir/releases/$previous_version/compose.yml"
  if [ -z "$previous_version" ] || [ ! -f "$previous_compose" ]; then complete_command "$command_id" false "" "No previous release is available"; return 0; fi
  rollback_log="$(mktemp)"
  if ! compose_release_command_timed 300 "$previous_compose" "felania_$application_slug" up -d --remove-orphans >"$rollback_log" 2>&1 || ! wait_for_compose_health "$previous_compose" "felania_$application_slug" compose "" 90; then
    error_output="$(tail -c 1800 "$rollback_log")"; rm -f "$rollback_log"; complete_command "$command_id" false "" "Rollback failed: $error_output"; return 0
  fi
  printf '%s\n' "$previous_version" > "$app_dir/.felania-current.new"; mv -f "$app_dir/.felania-current.new" "$app_dir/.felania-current"
  printf '%s\n' 'running' > "$app_dir/.felania-state.new"; mv -f "$app_dir/.felania-state.new" "$app_dir/.felania-state"
  if [ -n "$current_version" ]; then printf '%s\n' "$current_version" > "$app_dir/.felania-previous.new"; mv -f "$app_dir/.felania-previous.new" "$app_dir/.felania-previous"; fi
  output="$(tail -c 12000 "$rollback_log")"; rm -f "$rollback_log"
  complete_command "$command_id" true "Rolled back $application_slug to $previous_version.\n$output" ""
}

application_lifecycle() {
  response="$1"
  command_id="$(printf '%s' "$response" | jq -r '.command.id')"
  action="$(printf '%s' "$response" | jq -r '.command.payload.action // empty')"
  application_slug="$(printf '%s' "$response" | jq -r '.command.payload.applicationSlug // empty')"
  health_type="$(printf '%s' "$response" | jq -r '.command.payload.healthType // "compose"')"
  health_target="$(printf '%s' "$response" | jq -r '.command.payload.healthTarget // empty')"
  health_timeout="$(printf '%s' "$response" | jq -r '.command.payload.healthTimeout // 90')"
  if ! printf '%s' "$application_slug" | grep -Eq '^[a-z0-9][a-z0-9-]{0,47}$' || ! printf '%s' "$action" | grep -Eq '^(stop|start|restart|uninstall|purge)$'; then
    complete_command "$command_id" false "" "Application lifecycle request was rejected"; return 0
  fi
  if [ "$health_type" = "http" ]; then
    printf '%s' "$health_target" | grep -Eq '^https?://(localhost|127\.0\.0\.1|\[::1\])(:[0-9]{1,5})?(/.*)?$' || { complete_command "$command_id" false "" "Health URL was rejected"; return 0; }
  elif [ "$health_type" != "compose" ]; then complete_command "$command_id" false "" "Health check type was rejected"; return 0; fi
  case "$health_timeout" in ''|*[!0-9]*) health_timeout=90 ;; esac
  [ "$health_timeout" -ge 15 ] || health_timeout=15
  [ "$health_timeout" -le 300 ] || health_timeout=300
  app_dir="/opt/felania/apps/$application_slug"
  current_version="$(head -1 "$app_dir/.felania-current" 2>/dev/null || true)"
  compose_file="$app_dir/releases/$current_version/compose.yml"
  [ -n "$current_version" ] && [ -f "$compose_file" ] || { complete_command "$command_id" false "" "No installed release is available for $application_slug"; return 0; }
  command -v docker >/dev/null 2>&1 || { complete_command "$command_id" false "" "Docker is not installed on this device"; return 0; }
  compose_command version >/dev/null 2>&1 || { complete_command "$command_id" false "" "Docker Compose is required"; return 0; }
  lifecycle_log="$(mktemp)"
  lifecycle_state=""
  case "$action" in
    stop)
      if compose_release_command_timed 300 "$compose_file" "felania_$application_slug" stop >"$lifecycle_log" 2>&1; then lifecycle_state=stopped
      else error_output="$(tail -c 1800 "$lifecycle_log")"; rm -f "$lifecycle_log"; complete_command "$command_id" false "" "Stop failed: $error_output"; return 0; fi
      ;;
    start)
      if ! compose_release_command_timed 300 "$compose_file" "felania_$application_slug" up -d --remove-orphans >"$lifecycle_log" 2>&1 || ! wait_for_compose_health "$compose_file" "felania_$application_slug" "$health_type" "$health_target" "$health_timeout"; then
        compose_release_command_timed 300 "$compose_file" "felania_$application_slug" stop >>"$lifecycle_log" 2>&1 || true
        printf '%s\n' 'stopped' > "$app_dir/.felania-state.new"; mv -f "$app_dir/.felania-state.new" "$app_dir/.felania-state"
        error_output="$(tail -c 1800 "$lifecycle_log")"; rm -f "$lifecycle_log"; complete_command "$command_id" false "" "Start health validation failed; application stopped. $error_output"; send_heartbeat || true; return 0
      fi
      lifecycle_state=running
      ;;
    restart)
      if ! compose_release_command_timed 300 "$compose_file" "felania_$application_slug" restart >"$lifecycle_log" 2>&1 || ! wait_for_compose_health "$compose_file" "felania_$application_slug" "$health_type" "$health_target" "$health_timeout"; then
        error_output="$(tail -c 1800 "$lifecycle_log")"; rm -f "$lifecycle_log"; complete_command "$command_id" false "" "Restart health validation failed: $error_output"; return 0
      fi
      lifecycle_state=running
      ;;
    uninstall)
      if compose_release_command_timed 300 "$compose_file" "felania_$application_slug" down --remove-orphans >"$lifecycle_log" 2>&1; then lifecycle_state=uninstalled
      else error_output="$(tail -c 1800 "$lifecycle_log")"; rm -f "$lifecycle_log"; complete_command "$command_id" false "" "Uninstall failed: $error_output"; return 0; fi
      ;;
    purge)
      if ! compose_release_command_timed 300 "$compose_file" "felania_$application_slug" down -v --remove-orphans >"$lifecycle_log" 2>&1; then
        error_output="$(tail -c 1800 "$lifecycle_log")"; rm -f "$lifecycle_log"; complete_command "$command_id" false "" "Purge failed before local release removal: $error_output"; return 0
      fi
      rm -rf "$app_dir"
      ;;
  esac
  if [ -n "$lifecycle_state" ]; then printf '%s\n' "$lifecycle_state" > "$app_dir/.felania-state.new"; mv -f "$app_dir/.felania-state.new" "$app_dir/.felania-state"; fi
  output="$(tail -c 12000 "$lifecycle_log")"; rm -f "$lifecycle_log"
  complete_command "$command_id" true "Application $application_slug $action completed.\n$output" ""
  send_heartbeat || true
}

run_command() {
  response="$1"
  command_id="$(printf '%s' "$response" | jq -r '.command.id')"
  command_type="$(printf '%s' "$response" | jq -r '.command.commandType')"
  if [ "$command_type" = "deploy_release" ]; then deploy_release "$response"; return 0; fi
  if [ "$command_type" = "rollback_release" ]; then rollback_release "$response"; return 0; fi
  if [ "$command_type" = "application_lifecycle" ]; then application_lifecycle "$response"; return 0; fi
  result=""; error=""; success=true; reboot_after=false; update_after=false
  case "$command_type" in
    collect_diagnostics)
      result="$(printf '%s\n' "== uptime ==" "$(uptime 2>&1)" "== disk ==" "$(df -h / 2>&1)" "== memory ==" "$(free -m 2>&1 || cat /proc/meminfo 2>&1 | head -20)" "== network ==" "$(ip -brief address 2>&1 || ifconfig 2>&1)" | head -c 15000)"
      ;;
    list_services)
      if command -v systemctl >/dev/null 2>&1; then result="$(systemctl list-units --type=service --all --no-pager --no-legend 2>&1 | head -c 15000)"
      elif command -v service >/dev/null 2>&1; then result="$(service --status-all 2>&1 | head -c 15000)"
      elif [ -d /etc/init.d ]; then result="$(find /etc/init.d -maxdepth 1 -type f -printf '%f\n' 2>/dev/null | sort | head -c 15000)"
      else success=false; error="No supported service manager found"; fi
      ;;
    service_status)
      service_name="$(printf '%s' "$response" | jq -r '.command.payload.service')"
      if ! printf '%s' "$service_name" | grep -Eq '^[a-zA-Z0-9@_.-]{1,80}$'; then success=false; error="Invalid service name"
      elif command -v systemctl >/dev/null 2>&1; then result="$(systemctl status --no-pager --full "$service_name" 2>&1 | head -c 15000 || true)"
      elif command -v service >/dev/null 2>&1; then result="$(service "$service_name" status 2>&1 | head -c 15000 || true)"
      else success=false; error="No supported service manager found"; fi
      ;;
    service_logs)
      service_name="$(printf '%s' "$response" | jq -r '.command.payload.service')"
      lines="$(printf '%s' "$response" | jq -r '.command.payload.lines // 100')"
      if ! printf '%s' "$service_name" | grep -Eq '^[a-zA-Z0-9@_.-]{1,80}$' || ! printf '%s' "$lines" | grep -Eq '^[0-9]+$' || [ "$lines" -lt 20 ] || [ "$lines" -gt 200 ]; then success=false; error="Invalid service name or line count"
      elif command -v journalctl >/dev/null 2>&1; then result="$(journalctl -u "$service_name" -n "$lines" --no-pager -o short-iso 2>&1 | head -c 15000)"
      elif command -v logread >/dev/null 2>&1; then result="$(logread 2>&1 | grep -F "$service_name" | tail -n "$lines" | head -c 15000)"
      else success=false; error="No supported system log reader found"; fi
      ;;
    restart_service)
      service_name="$(printf '%s' "$response" | jq -r '.command.payload.service')"
      if ! printf '%s' "$service_name" | grep -Eq '^[a-zA-Z0-9@_.-]{1,80}$'; then success=false; error="Invalid service name"
      elif command -v systemctl >/dev/null 2>&1; then if output="$(systemctl restart "$service_name" 2>&1)"; then result="Service $service_name restarted"; else success=false; error="$output"; fi
      elif command -v service >/dev/null 2>&1; then if output="$(service "$service_name" restart 2>&1)"; then result="Service $service_name restarted"; else success=false; error="$output"; fi
      else success=false; error="No supported service manager found"; fi
      ;;
    set_agent_interval)
      interval="$(printf '%s' "$response" | jq -r '.command.payload.interval')"
      if printf '%s' "$interval" | grep -Eq '^[0-9]+$' && [ "$interval" -ge 15 ] && [ "$interval" -le 3600 ]; then
        if grep -q '^FELANIA_INTERVAL=' "$CONFIG_FILE"; then sed -i "s/^FELANIA_INTERVAL=.*/FELANIA_INTERVAL=$interval/" "$CONFIG_FILE"; else printf 'FELANIA_INTERVAL=%s\n' "$interval" >> "$CONFIG_FILE"; fi
        FELANIA_INTERVAL="$interval"; result="Heartbeat interval set to $interval seconds"
      else success=false; error="Invalid heartbeat interval"; fi
      ;;
    network_check)
      target="$(printf '%s' "$response" | jq -r '.command.payload.target')"
      if ! printf '%s' "$target" | grep -Eq '^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,252}$'; then success=false; error="Invalid network target"
      else
        if command -v getent >/dev/null 2>&1; then dns_output="$(getent ahosts "$target" 2>&1 | head -10)"
        elif command -v nslookup >/dev/null 2>&1; then dns_output="$(nslookup "$target" 2>&1 | head -20)"
        else dns_output="No DNS lookup utility found"; fi
        ping_output="$(ping -c 3 -W 3 "$target" 2>&1 || true)"
        result="$(printf '%s\n' "== resolution ==" "$dns_output" "== connectivity ==" "$ping_output" | head -c 15000)"
      fi
      ;;
    update_agent) result="Guarded agent update check accepted"; update_after=true ;;
    reboot) result="Reboot accepted"; reboot_after=true ;;
    *) success=false; error="Unsupported command" ;;
  esac
  complete_command "$command_id" "$success" "$result" "$error" || return 1
  if [ "$update_after" = true ]; then check_for_update true || log "Manual agent update failed"; fi
  if [ "$reboot_after" = true ]; then log "Reboot requested"; sleep 2; reboot; fi
}

last_heartbeat=0
last_update_check=0
heartbeat_healthy=false
log "Felania agent $AGENT_VERSION started"
while true; do
  now="$(date +%s)"
  if [ $((now-last_heartbeat)) -ge "$FELANIA_INTERVAL" ]; then
    if send_heartbeat; then last_heartbeat="$now"; heartbeat_healthy=true; else log "Heartbeat failed; will retry"; fi
  fi
  if [ $((now-last_update_check)) -ge "$FELANIA_UPDATE_INTERVAL" ]; then
    last_update_check="$now"
    check_for_update false || log "Agent update check will retry later"
  fi
  response_file="$(mktemp)"
  status="$(curl --config "$CURL_AUTH_CONFIG" -sS --connect-timeout 8 --max-time 20 -o "$response_file" -w '%{http_code}' -X POST "$FELANIA_URL/api/v1/agent/commands/claim" || echo 000)"
  if [ "$status" = "200" ]; then
    run_command "$(cat "$response_file")" || log "Command completion failed"
  elif [ "$status" != "204" ] && [ "$status" != "000" ]; then
    log "Command poll returned HTTP $status"
  fi
  rm -f "$response_file"
  if [ "$heartbeat_healthy" = true ] && { [ "$status" = "200" ] || [ "$status" = "204" ]; }; then confirm_pending_update; fi
  sleep "$FELANIA_COMMAND_INTERVAL"
done
