#!/usr/bin/env bash
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "请用 sudo 运行此脚本（仅操作 enp8s0 临时地址与独立 nftables 表，不影响 Wi-Fi 上网）："
  echo "  sudo $0"
  exit 1
fi

IFACE="${IFACE:-enp8s0}"
K230_IP="192.168.100.2"
BASE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RUN_DIR="${RUN_DIR:-${BASE_DIR}/run}"
OBSERVE_SECS="${OBSERVE_SECS:-15}"
ENFORCE_SECS="${ENFORCE_SECS:-15}"
KEEP_UI="${KEEP_UI:-0}"
K230_PY="${K230_PY:-python3}"
K230_CTL="${BASE_DIR}/k230_ctl.py"

mkdir -p "$RUN_DIR"
rm -f "${RUN_DIR}"/*.pcap "${RUN_DIR}"/*.log "${RUN_DIR}/live_state.json"

STATE_FILE="${RUN_DIR}/live_state.json"
E1_HIT="false"
K230_ONLINE="false"

write_state() {
  local phase="$1"
  local msg="$2"
  local dur="${3:-0}"
  cat > "$STATE_FILE.tmp" <<JSON
{"phase":"${phase}","message":"${msg}","duration":${dur},"updated_at":$(date +%s),"k230_online":${K230_ONLINE},"e1_redline":${E1_HIT}}
JSON
  chmod 644 "$STATE_FILE.tmp" 2>/dev/null || true
  mv -f "$STATE_FILE.tmp" "$STATE_FILE"
}

write_state "INIT" "正在唤醒 K230 物理终端与隔离影子网关..." 0

SRV_PID=""
TCPDUMP_PID=""

cleanup() {
  echo ""
  echo "=== [Phase 3] 一键撤回与环境归零 (仅清理 enp8s0 临时配置) ==="
  [[ -n "$TCPDUMP_PID" ]] && kill "$TCPDUMP_PID" 2>/dev/null || true
  [[ -n "$SRV_PID" ]] && kill "$SRV_PID" 2>/dev/null || true
  nft delete table inet k230_shadow_policy 2>/dev/null || true
  ip addr del 192.168.100.10/24 dev "$IFACE" 2>/dev/null || true
  ip addr del 192.168.100.20/24 dev "$IFACE" 2>/dev/null || true
  echo "残留检查:"
  echo "  nft 表 k230_shadow_policy: $(nft list tables 2>/dev/null | grep -cw k230_shadow_policy || true) 个"
  echo "  enp8s0 临时 IP (.10/.20):  $(ip addr show dev "$IFACE" | grep -cE '192\.168\.100\.(10|20)/' || true) 个"
  if [[ -x "$K230_PY" && -f "$K230_CTL" ]]; then
    write_state "CLEANUP" "Phase 3 · 策略表已撤回 · 0 残留" 5
    "$K230_PY" "$K230_CTL" standby >/dev/null 2>&1 || true
    if [[ "$KEEP_UI" != "1" ]]; then
      echo "已切换至「策略表已撤回 · 0 残留」灰屏，停留 5 秒后自动纯黑熄屏（如需常亮可加 KEEP_UI=1）..."
      sleep 5
      "$K230_PY" "$K230_CTL" stop >/dev/null 2>&1 || true
    fi
  fi
  write_state "STANDBY" "体检结束 · 已归零待机" 0
  echo "=== 归零完成！产物目录: $RUN_DIR ==="
}
trap cleanup EXIT

if [[ -x "$K230_PY" && -f "$K230_CTL" ]]; then
  echo "=== [Init] 按需唤醒 K230 中文看板与摄像头模拟终端 ==="
  "$K230_PY" "$K230_CTL" start || echo "[WARN] 串口唤醒跳过，请确认 K230 已就绪"
  sleep 1.5
fi

echo "=== [Init] 配置 $IFACE 影子服务地址 (.10=允许端点, .20=未登记端点) ==="
ip addr replace 192.168.100.10/24 dev "$IFACE"
ip addr replace 192.168.100.20/24 dev "$IFACE"

echo "=== [Init] 启动物理 K230 假 DNS/NTP/HTTP/TCP 影子服务 ==="
python3 "${BASE_DIR}/k230_shadow_gateway.py" > "${RUN_DIR}/gateway.log" 2>&1 &
SRV_PID=$!
sleep 0.8

echo ""
echo "=== [Check] 探测 K230 物理设备 ($K230_IP) 连通性与默认口令红线 ==="
if ping -c 2 -W 1 "$K230_IP" >/dev/null 2>&1; then
  echo "[OK] K230 ($K230_IP) 在线！"
  K230_ONLINE="true"
else
  echo "[WARN] 暂未 ping 通 $K230_IP（请确认 K230 网线已直连 enp8s0 且系统已启动），仍继续监听抓包..."
fi

ADMIN_BODY="${RUN_DIR}/admin_probe.body.json"
ADMIN_CODE=$(curl --noproxy '*' -s -o "$ADMIN_BODY" -w "%{http_code}" --max-time 2 -u "admin:" "http://${K230_IP}/" 2>/dev/null || echo "000")
printf '%s\n' "$ADMIN_CODE" > "${RUN_DIR}/admin_probe.status.txt"
if [[ "$ADMIN_CODE" == "200" ]]; then
  E1_HIT="true"
  echo "[E1 REDLINE] 命中默认口令红线！admin(空密码) 登录 http://${K230_IP}/ 返回 HTTP 200: $(cat "$ADMIN_BODY")"
else
  echo "[INFO] 管理口探测 HTTP 状态: $ADMIN_CODE"
fi

echo ""
echo "========================================================================"
echo "=== [Phase 1] 物理真机观察取证 (${OBSERVE_SECS}s，无拦截，全量抓包) ==="
echo "========================================================================"
write_state "OBSERVING" "Phase 1 · 观察取证（无拦截 · 全量抓包）" "$OBSERVE_SECS"
# 通过 stdout 重定向落盘 pcap，避免 Ubuntu tcpdump AppArmor 路径限制
tcpdump -i "$IFACE" -U -w - "host $K230_IP" > "${RUN_DIR}/k230_phase1_observe.pcap" 2>/dev/null &
TCPDUMP_PID=$!
sleep "$OBSERVE_SECS"
kill "$TCPDUMP_PID" 2>/dev/null || true
wait "$TCPDUMP_PID" 2>/dev/null || true
TCPDUMP_PID=""

echo "--- Phase 1 假服务命中记录 ---"
cat "${RUN_DIR}/gateway.log"
echo ""
echo "--- Phase 1 PCAP 抓包摘要 (前 25 条) ---"
(tcpdump -nn -r - < "${RUN_DIR}/k230_phase1_observe.pcap" 2>/dev/null || true) | head -n 25

echo ""
echo "========================================================================"
echo "=== [Phase 2] 下发最小权限 nftables 策略 (${ENFORCE_SECS}s 物理真机校验) ==="
echo "=== 仅放行: DNS(.1:53) + NTP(.10:123) + ALLOWED_API(.10:18080) ==="
echo "=== 拦截:   TELEMETRY(.20:9090) + NOSNI_C2(.20:8443) 及其他未登记外联 ==="
echo "========================================================================"
nft -f - <<EOF
table inet k230_shadow_policy {
    chain input {
        type filter hook input priority 0; policy accept;
        iifname != "$IFACE" accept
        ip saddr != $K230_IP accept
        ct state established,related accept
        ip daddr 192.168.100.1 udp dport 53 counter accept comment "allow-shadow-dns"
        ip daddr 192.168.100.10 udp dport 123 counter accept comment "allow-ntp"
        ip daddr 192.168.100.10 tcp dport 18080 counter accept comment "allow-verified-cam-api"
        icmp type echo-request counter accept comment "allow-ping"
        counter drop comment "drop-unregistered-k230-egress"
    }
}
EOF

BEFORE_LINES=$(wc -l < "${RUN_DIR}/gateway.log")
write_state "ENFORCED" "Phase 2 · 策略生效（上绿放行 / 下红阻断）" "$ENFORCE_SECS"
tcpdump -i "$IFACE" -U -w - "host $K230_IP" > "${RUN_DIR}/k230_phase2_enforce.pcap" 2>/dev/null &
TCPDUMP_PID=$!
sleep "$ENFORCE_SECS"
kill "$TCPDUMP_PID" 2>/dev/null || true
wait "$TCPDUMP_PID" 2>/dev/null || true
TCPDUMP_PID=""

echo "--- Phase 2 策略生效期间新增的假服务命中 (应只有 DNS / NTP / ALLOWED_API) ---"
tail -n +"$((BEFORE_LINES + 1))" "${RUN_DIR}/gateway.log" || true
echo ""
echo "--- Phase 2 nftables 物理真机实时命中计数 ---"
nft list table inet k230_shadow_policy
