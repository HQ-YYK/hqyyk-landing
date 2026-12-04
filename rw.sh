#!/bin/bash
# rootwatch: /root 文件快照监控（小兔云）
# 每 5 分钟 + 开机 30 秒各跑一次：对 /root 全部文件做清单快照（路径|大小|mtime），
# 与上一份对比：删除 -> 飞书红卡告警（炭火鸡）+ 写日志；新增/改动 -> 只写日志。
# 例外：/root/briefing-news/ 下的文件按 7 天轮换删除，不告警；
# 但单次删除 >= 8 个文件时无视例外，一律告警（防整目录被清）。
# 状态存 /var/lib/rootwatch（不在 /root 里），日志 /var/log/rootwatch.log，
# 变动时的快照副本保留 7 天自清理，日志超 512KB 截断。
# 只记录路径/大小/时间，不记录任何文件内容。
# 公共库被删时（/root 被清）发不出卡，但日志仍会写到 /var/log。
[ -f /root/monitor_common.sh ] && . /root/monitor_common.sh
S=/var/lib/rootwatch
L=/var/log/rootwatch.log
mkdir -p "$S"
ts=$(date '+%F %T')
find /root -type f -printf '%p|%s|%T@\n' 2>/dev/null | sort > "$S/curr.txt"
cut -d'|' -f1 "$S/curr.txt" > "$S/curr.paths"
if [ ! -f "$S/prev.paths" ]; then
  mv "$S/curr.txt" "$S/prev.txt"; mv "$S/curr.paths" "$S/prev.paths"
  echo "[$ts] baseline: $(wc -l < "$S/prev.paths") files" >> "$L"
  exit 0
fi
DEL=$(comm -23 "$S/prev.paths" "$S/curr.paths")
ADD=$(comm -13 "$S/prev.paths" "$S/curr.paths")
CHG=$(awk -F'|' 'NR==FNR{a[$1]=$0;next} ($1 in a) && a[$1]!=$0{print $1}' "$S/prev.txt" "$S/curr.txt")
count() { printf '%s' "$1" | grep -c .; }
DEL_N=$(count "$DEL"); ADD_N=$(count "$ADD"); CHG_N=$(count "$CHG")
DEL_REAL=$(printf '%s\n' "$DEL" | grep -v '^/root/briefing-news/' | grep .)
DEL_REAL_N=$(count "$DEL_REAL")
if [ "$DEL_N" -gt 0 ] || [ "$ADD_N" -gt 0 ] || [ "$CHG_N" -gt 0 ]; then
  cp "$S/curr.txt" "$S/snap-$(date +%Y%m%d-%H%M%S).txt"
  {
    echo "[$ts] deleted=$DEL_N added=$ADD_N changed=$CHG_N"
    [ "$DEL_N" -gt 0 ] && { echo "--- deleted:"; printf '%s\n' "$DEL"; }
    [ "$ADD_N" -gt 0 ] && { echo "--- added:"; printf '%s\n' "$ADD"; }
    [ "$CHG_N" -gt 0 ] && { echo "--- changed:"; printf '%s\n' "$CHG"; }
  } >> "$L"
fi
if [ "$DEL_REAL_N" -gt 0 ] || [ "$DEL_N" -ge 8 ]; then
  body="**/root 有文件被删除**（删除 $DEL_N、新增 $ADD_N、改动 $CHG_N）
$(printf '%s\n' "$DEL" | head -20)"
  if [ "$(type -t feishu_card)" = "function" ]; then
    feishu_card "red" "rootwatch 告警" "小兔云 /root 文件删除" "$body" "rootwatch · 快照对比 · 详情见 /var/log/rootwatch.log" "删除告警" "$(metric_block "被删文件" "$DEL_N" "当前文件总数" "$(wc -l < "$S/curr.paths")")"
  else
    echo "[$ts] ALERT (feishu unavailable): deleted=$DEL_N" >> "$L"
  fi
fi
mv "$S/curr.txt" "$S/prev.txt"; mv "$S/curr.paths" "$S/prev.paths"
find "$S" -name 'snap-*.txt' -mtime +7 -delete 2>/dev/null
if [ "$(stat -c%s "$L" 2>/dev/null || echo 0)" -gt 524288 ]; then
  tail -c 262144 "$L" > "$L.tmp" && mv "$L.tmp" "$L"
fi
exit 0
