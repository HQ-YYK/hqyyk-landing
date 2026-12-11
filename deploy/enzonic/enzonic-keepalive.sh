#!/usr/bin/env bash
# Enzonic Twilight Meadow 保活脚本
# 用途：每周跑一次，用 Pterodactyl Client API 保持免费 Node.js 服务器在线。
#   免费档要求每周至少进一次面板，否则自动停机；本脚本用 API 调用代替人工进面板：
#   先查服务器状态，在线就只记日志下线；离线就发 start 信号拉起来。
#   API 调用本身就是一次面板活动；若 Enzonic 改口径要求必须浏览器打开面板，
#   本脚本的日志会显示调用成功但服务器仍停机，届时改回人工/浏览器保活。
#
# 运行位置：Azure 监控中枢（监控脚本的家），systemd timer 每周跑一次。
#   不要放在 Muse VM 上跑：Muse VM 的出站网络/DNS 结论不可信，且不是监控中枢。
# 密钥：绝不写进本脚本。只读 /root/enzonic-api-key（Client API key，ptlc_ 开头，
#   在 Enzonic 面板 Account > API Credentials 里新建，权限 600，仅本账号的服务器）。
#   密钥值不记入任何聊天、记忆与文件（除该 600 文件本身）。
# 服务器：不硬编码 ID。先 GET /api/client 列出服务器，按名字 Twilight Meadow 找 identifier，
#   再查它的 resources / 发 power 信号。
#
# 依赖：curl、jq。退出码：0=在线或已拉起，1=用法/配置错，2=面板调用失败，3=拉起后仍离线。
set -u
set -o pipefail

PANEL_URL="${ENZONIC_PANEL_URL:-https://beta.panel.enzonic.com}"
KEY_FILE="${ENZONIC_API_KEY_FILE:-/root/enzonic-api-key}"
SERVER_NAME="${ENZONIC_SERVER_NAME:-Twilight Meadow}"
LOG_FILE="${ENZONIC_KEEPALIVE_LOG:-/root/enzonic-keepalive.log}"
CURL_OPTS=(--silent --show-error --max-time 30)

log() { printf '%s %s\n' "$(date '+%Y-%m-%d %H:%M:%S %Z')" "$*" | tee -a "$LOG_FILE"; }

# --- 配置检查 ---
if [ ! -f "$KEY_FILE" ]; then
  echo "ERROR: API key file not found: $KEY_FILE (create it in Enzonic panel: Account > API Credentials, chmod 600)" >&2
  exit 1
fi
API_KEY="$(cat "$KEY_FILE")"
# 去掉首尾空白/换行
API_KEY="$(printf '%s' "$API_KEY" | tr -d '[:space:]')"
if [ -z "$API_KEY" ]; then echo "ERROR: API key file is empty: $KEY_FILE" >&2; exit 1; fi
case "$API_KEY" in ptlc_*|hydro_*) ;; *) echo "ERROR: API key does not start with ptlc_ or hydro_ (need a Client API key, not Application key)" >&2; exit 1;; esac

AUTH=(-H "Authorization: Bearer $API_KEY" -H "Accept: application/json" -H "Content-Type: application/json")

# --- 列出服务器，找 Twilight Meadow 的 identifier ---
LIST_JSON="$(curl "${CURL_OPTS[@]}" "${AUTH[@]}" "$PANEL_URL/api/client" 2>&1)"
LIST_RC=$?
if [ $LIST_RC -ne 0 ] || [ -z "$LIST_JSON" ]; then
  log "FAIL list servers: curl rc=$LIST_RC body=$LIST_JSON"
  exit 2
fi
SERVER_ID="$(printf '%s' "$LIST_JSON" | jq -r --arg name "$SERVER_NAME" \
  '.data[] | select(.attributes.name == $name) | .attributes.identifier' | head -n 1)"
if [ -z "$SERVER_ID" ] || [ "$SERVER_ID" = "null" ]; then
  log "FAIL server not found: name=$SERVER_NAME list=$(printf '%s' "$LIST_JSON" | head -c 500)"
  exit 2
fi
log "server=$SERVER_NAME id=$SERVER_ID panel=$PANEL_URL"

# --- 查当前状态 ---
RES_JSON="$(curl "${CURL_OPTS[@]}" "${AUTH[@]}" "$PANEL_URL/api/client/servers/$SERVER_ID/resources" 2>&1)"
RES_RC=$?
if [ $RES_RC -ne 0 ] || [ -z "$RES_JSON" ]; then
  log "FAIL resources: curl rc=$RES_RC body=$RES_JSON"
  exit 2
fi
STATE="$(printf '%s' "$RES_JSON" | jq -r '.attributes.current_state // empty')"
if [ -z "$STATE" ]; then
  log "FAIL resources parse: body=$(printf '%s' "$RES_JSON" | head -c 500)"
  exit 2
fi
log "state=$STATE"

if [ "$STATE" = "running" ]; then
  log "OK already running, nothing to do"
  exit 0
fi

# --- 离线：发 start，等待后复查 ---
log "offline ($STATE), sending start"
POWER_HTTP="$(curl "${CURL_OPTS[@]}" -o /dev/null -w '%{http_code}' -X POST "${AUTH[@]}" \
  -d '{"signal":"start"}' "$PANEL_URL/api/client/servers/$SERVER_ID/power" 2>&1)"
if [ "$POWER_HTTP" != "204" ] && [ "$POWER_HTTP" != "200" ]; then
  log "FAIL power start: http=$POWER_HTTP"
  exit 2
fi
sleep 60
RES2_JSON="$(curl "${CURL_OPTS[@]}" "${AUTH[@]}" "$PANEL_URL/api/client/servers/$SERVER_ID/resources" 2>&1)"
STATE2="$(printf '%s' "$RES2_JSON" | jq -r '.attributes.current_state // empty')"
log "state_after_start=$STATE2"
if [ "$STATE2" = "running" ] || [ "$STATE2" = "starting" ]; then
  log "OK started ($STATE2)"
  exit 0
fi
log "FAIL still not running after start: state=$STATE2"
exit 3
