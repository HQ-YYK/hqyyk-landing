#!/bin/bash
# 服务器状态检测：每 5 分钟跑一次（systemd timer），状态变化才发飞书
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck disable=SC1091
. "$SCRIPT_DIR/monitor_common.sh"

STATE_DIR="/root/monitor_state"
LOG_FILE="/root/monitor.log"
mkdir -p "$STATE_DIR"

# 本轮确认的状态变化（合并发卡用）：report() 只记列表，不直接发卡
BATCH_DIR="$(mktemp -d 2>/dev/null || echo "/tmp/monitor-batch-$$")"
mkdir -p "$BATCH_DIR"
trap '[ -n "$BATCH_DIR" ] && rm -rf "$BATCH_DIR"' EXIT
DOWN_LIST="$BATCH_DIR/down"
UP_LIST="$BATCH_DIR/up"
: > "$DOWN_LIST"
: > "$UP_LIST"

log() { echo "[$(now_cn)] $*" >> "$LOG_FILE";}

# flap_count <名字>：清掉 .flaps 里超过 3600 秒的旧条目，回显 1 小时内的状态变化次数
flap_count() {
local flaps_file keep_file now_s ts
flaps_file="$STATE_DIR/$1.flaps"
keep_file="$BATCH_DIR/flaps_keep"
now_s="$(date +%s)"
[ -f "$flaps_file" ] || { echo 0; return 0; }
: > "$keep_file"
while IFS= read -r ts || [ -n "$ts" ]; do
case "$ts" in ''|*[!0-9]*) continue;; esac
[ "$ts" -gt $((now_s - 3600)) ] && echo "$ts" >> "$keep_file"
done < "$flaps_file"
mv "$keep_file" "$flaps_file"
wc -l < "$flaps_file"
}

# report <名字> <UP|DOWN> <详情>
# 二次确认：连续 2 次观测到同一状态变化才算确认，第一次只记待定、不发卡；
# 确认的变化记进本轮列表，全部检测跑完后由 send_batch 合并发一张卡；
# 发卡成功才更新已确认状态（状态=DOWN 即用户已收到告警）；
# 冷却（30 分钟内不重复发 DOWN 告警）由 send_batch 在发正常卡之前过滤，抖动汇总不受冷却限制
report() {
local name status detail state_file pending_file prev pstatus pcount
name="$1"
status="$2"
detail="$3"
state_file="$STATE_DIR/$name"
pending_file="$STATE_DIR/$name.pending"
prev="UNKNOWN"
[ -f "$state_file" ] && prev="$(cat "$state_file")"
if [ "$prev" = "$status" ]; then
rm -f "$pending_file"
return 0
fi
if [ "$prev" = "UNKNOWN" ] && [ "$status" = "UP" ]; then
echo "$status" > "$state_file"
rm -f "$pending_file"
log "$name: init UP ($detail)"
return 0
fi
pstatus=""
pcount=0
if [ -f "$pending_file" ]; then
pstatus="$(cut -d: -f1 "$pending_file")"
pcount="$(cut -d: -f2 "$pending_file")"
case "$pcount" in ''|*[!0-9]*) pcount=0;; esac
[ "$pstatus" = "$status" ] || pcount=0
fi
pcount=$((pcount + 1))
echo "$status:$pcount" > "$pending_file"
if [ "$pcount" -lt 2 ]; then
log "$name: $prev -> $status pending ($pcount/2) ($detail)"
return 0
fi
if [ "$status" = "DOWN" ]; then
echo "$name|$detail" >> "$DOWN_LIST"
else
echo "$name|$detail" >> "$UP_LIST"
fi
}

# send_batch：本轮确认的变化合并发卡（最多一张正常卡 + 一张抖动汇总卡）
# 成功才更新已确认状态（DOWN 同时写 last_alert，并把 epoch 追加到 .flaps）；失败不更新任何状态；
# 正常路由的 DOWN 先过冷却（30 分钟内已发过告警则跳过、不更新状态），抖动路由的走汇总卡、不受冷却限制；
# 抖动节流的主机按任务要求状态照常更新、只记日志、不发卡（用户已在 1 小时内收到过该台的抖动汇总）
send_batch() {
local down_n up_n now_s flap_list tmp_down tmp_up line name detail fc nd nu color title subtitle body category metric prev now2 nf fsend status fcount sent_file sent_s ns fbody fmetric keep_down now3 last_file last_s
down_n="$(wc -l < "$DOWN_LIST")"
up_n="$(wc -l < "$UP_LIST")"
down_n="${down_n//[[:space:]]/}"
up_n="${up_n//[[:space:]]/}"
[ "$down_n" = "0" ] && [ "$up_n" = "0" ] && return 0
now_s="$(date +%s)"
flap_list="$BATCH_DIR/flap"
tmp_down="$BATCH_DIR/down2"
tmp_up="$BATCH_DIR/up2"
: > "$flap_list"
: > "$tmp_down"
: > "$tmp_up"
while IFS= read -r line || [ -n "$line" ]; do
name="${line%%|*}"
fc="$(flap_count "$name")"
fc="${fc//[[:space:]]/}"
if [ "$fc" -ge 2 ]; then
echo "$name|DOWN|$((fc + 1))" >> "$flap_list"
else
echo "$line" >> "$tmp_down"
fi
done < "$DOWN_LIST"
while IFS= read -r line || [ -n "$line" ]; do
name="${line%%|*}"
fc="$(flap_count "$name")"
fc="${fc//[[:space:]]/}"
if [ "$fc" -ge 2 ]; then
echo "$name|UP|$((fc + 1))" >> "$flap_list"
else
echo "$line" >> "$tmp_up"
fi
done < "$UP_LIST"
# 冷却过滤（只针对正常路由的 DOWN；抖动路由的走汇总卡，不受冷却限制）：
# 30 分钟内已发过 DOWN 告警的，跳过本轮、不更新状态，下次运行继续重试
keep_down="$BATCH_DIR/down3"
: > "$keep_down"
now3="$(date +%s)"
while IFS= read -r line || [ -n "$line" ]; do
name="${line%%|*}"
detail="${line#*|}"
last_file="$STATE_DIR/$name.last_alert"
last_s=0
[ -f "$last_file" ] && last_s="$(cat "$last_file")"
case "$last_s" in ''|*[!0-9]*) last_s=0;; esac
if [ $((now3 - last_s)) -lt 1800 ]; then
log "$name: DOWN alert skipped (cooldown, last alert $(( (now3 - last_s) / 60 )) min ago) ($detail)"
else
echo "$line" >> "$keep_down"
fi
done < "$tmp_down"
nd="$(wc -l < "$keep_down")"
nu="$(wc -l < "$tmp_up")"
nd="${nd//[[:space:]]/}"
nu="${nu//[[:space:]]/}"
if [ "$nd" != "0" ] || [ "$nu" != "0" ]; then
if [ "$nd" != "0" ]; then
color="red"
title="服务器告警：${nd} 台异常"
subtitle="${nd} 台异常"
category="异常"
metric="$(metric_block "服务器" "${nd} 台异常" "状态" "异常")"
else
color="green"
title="服务器恢复：${nu} 台已恢复"
subtitle="${nu} 台已恢复"
category="已恢复"
metric="$(metric_block "服务器" "${nu} 台已恢复" "状态" "已恢复")"
fi
body=""
while IFS= read -r line || [ -n "$line" ]; do
name="${line%%|*}"
detail="${line#*|}"
body="${body}**$name** 异常
$detail
"
done < "$keep_down"
while IFS= read -r line || [ -n "$line" ]; do
name="${line%%|*}"
detail="${line#*|}"
body="${body}**$name** 已恢复
$detail
"
done < "$tmp_up"
if feishu_card "$color" "$title" "$subtitle" "$body" "时间：$(now_cn) · Azure 中枢" "$category" "$metric"; then
while IFS= read -r line || [ -n "$line" ]; do
name="${line%%|*}"
detail="${line#*|}"
prev="UNKNOWN"
[ -f "$STATE_DIR/$name" ] && prev="$(cat "$STATE_DIR/$name")"
now2="$(date +%s)"
echo "DOWN" > "$STATE_DIR/$name"
echo "$now2" > "$STATE_DIR/$name.last_alert"
echo "$now2" >> "$STATE_DIR/$name.flaps"
rm -f "$STATE_DIR/$name.pending"
log "$name: $prev -> DOWN ($detail)"
done < "$keep_down"
while IFS= read -r line || [ -n "$line" ]; do
name="${line%%|*}"
detail="${line#*|}"
prev="UNKNOWN"
[ -f "$STATE_DIR/$name" ] && prev="$(cat "$STATE_DIR/$name")"
now2="$(date +%s)"
echo "UP" > "$STATE_DIR/$name"
echo "$now2" >> "$STATE_DIR/$name.flaps"
rm -f "$STATE_DIR/$name.pending"
log "$name: $prev -> UP ($detail)"
done < "$tmp_up"
else
log "batch card send FAILED (down=$nd up=$nu)"
fi
fi
nf="$(wc -l < "$flap_list")"
nf="${nf//[[:space:]]/}"
[ "$nf" = "0" ] && return 0
fsend="$BATCH_DIR/flap_send"
: > "$fsend"
while IFS= read -r line || [ -n "$line" ]; do
name="${line%%|*}"
status="$(echo "$line" | cut -d'|' -f2)"
sent_file="$STATE_DIR/$name.flap_sent"
sent_s=0
[ -f "$sent_file" ] && sent_s="$(cat "$sent_file")"
case "$sent_s" in ''|*[!0-9]*) sent_s=0;; esac
if [ $((now_s - sent_s)) -lt 3600 ]; then
prev="UNKNOWN"
[ -f "$STATE_DIR/$name" ] && prev="$(cat "$STATE_DIR/$name")"
now2="$(date +%s)"
echo "$status" > "$STATE_DIR/$name"
echo "$now2" >> "$STATE_DIR/$name.flaps"
rm -f "$STATE_DIR/$name.pending"
log "$name: $prev -> $status (flap summary throttled, no card)"
else
echo "$line" >> "$fsend"
fi
done < "$flap_list"
ns="$(wc -l < "$fsend")"
ns="${ns//[[:space:]]/}"
[ "$ns" = "0" ] && return 0
fbody=""
while IFS= read -r line || [ -n "$line" ]; do
name="${line%%|*}"
fcount="$(echo "$line" | cut -d'|' -f3)"
fbody="${fbody}⚠️ $name 一小时内状态变化 $fcount 次
"
done < "$fsend"
fmetric="$(metric_block "服务器" "${ns} 台抖动" "状态" "抖动频繁")"
if feishu_card red "服务器抖动频繁" "${ns} 台抖动" "$fbody" "时间：$(now_cn) · Azure 中枢" "抖动频繁" "$fmetric"; then
while IFS= read -r line || [ -n "$line" ]; do
name="${line%%|*}"
status="$(echo "$line" | cut -d'|' -f2)"
prev="UNKNOWN"
[ -f "$STATE_DIR/$name" ] && prev="$(cat "$STATE_DIR/$name")"
now2="$(date +%s)"
echo "$status" > "$STATE_DIR/$name"
echo "$now2" > "$STATE_DIR/$name.flap_sent"
echo "$now2" >> "$STATE_DIR/$name.flaps"
rm -f "$STATE_DIR/$name.pending"
log "$name: $prev -> $status (flap summary sent)"
done < "$fsend"
else
log "flap summary send FAILED (hosts=$ns)"
fi
}

# --- 检测 ---
# GCP：m-ui 8443（VPN 数据面）+ nginx 443
if check_tcp 136.86.244.77 8443; then
report "GCP-VPN-8443" "UP" "m-ui 端口 8443 正常"
else
report "GCP-VPN-8443" "DOWN" "m-ui 端口 8443 连不上"
fi
if check_tcp 136.86.244.77 443; then
report "GCP-nginx-443" "UP" "nginx 端口 443 正常"
else
report "GCP-nginx-443" "DOWN" "nginx 端口 443 连不上"
fi

# 华为云新加坡：22
if check_tcp 111.91.16.60 22; then
report "华为云-新加坡" "UP" "22 端口正常"
else
report "华为云-新加坡" "DOWN" "22 端口连不上"
fi

# Azure 日本：22
if check_tcp 13.78.14.46 22; then
report "Azure-日本" "UP" "22 端口正常"
else
report "Azure-日本" "DOWN" "22 端口连不上"
fi

# Altare 新加坡 / Nodaroo ekko 已停用（2026-12-08）：不再检测、不再发卡，状态只在日报脚注带一句；
# 如需恢复，把下面两段检测按原样加回来（Altare 25891 端口、Nodaroo 7791 端口）。

# cloady proxy：HTTP 检测（拿到任何状态码都算活着）
if check_http "https://proxy-hqaeqnei-workspace-r6y0xr.cloady.io/"; then
report "cloady-proxy" "UP" "proxy 地址有 HTTP 响应"
else
report "cloady-proxy" "DOWN" "proxy 地址无 HTTP 响应"
fi

# hqyyk.loc.cc 主页：用户自己用，Yunamo 健康检查查的就是 @（30 天内必须指到
# 能打开、有有效证书的网站，否则域名收回）；check_http 不带 -k，证书有问题判 DOWN
if check_http "https://hqyyk.loc.cc/"; then
report "hqyyk-apex" "UP" "主页 HTTPS 正常"
else
report "hqyyk-apex" "DOWN" "主页 HTTPS 不通或证书无效"
fi

# test.hqyyk.de5.net：Cloudflare Pages 落地页（学习消息 JSON 也放这里）
if check_http "https://test.hqyyk.de5.net/"; then
report "hqyyk-test" "UP" "落地页 HTTPS 正常"
else
report "hqyyk-test" "DOWN" "落地页 HTTPS 不通或证书无效"
fi

# 本机磁盘：>80% 报警
disk_used="$(df / | awk 'NR==2 {print $5}' | tr -d '%')"
if [ -n "$disk_used" ] && [ "$disk_used" -ge 80 ]; then
report "Azure-磁盘" "DOWN" "磁盘使用率 ${disk_used}%（超过 80%）"
else
report "Azure-磁盘" "UP" "磁盘使用率 ${disk_used:-?}%"
fi

# 本轮确认的变化合并发卡
send_batch

# 日志轮转：只留最后 500 行
if [ -f "$LOG_FILE" ]; then
tail -n 500 "$LOG_FILE" > "$LOG_FILE.tmp" && mv "$LOG_FILE.tmp" "$LOG_FILE"
fi
