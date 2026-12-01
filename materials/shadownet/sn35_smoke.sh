#!/usr/bin/env bash
# S1（SN-3.5）真实 netns 手工 smoke：建网 → 假服务 → 抓包 → 检查 → teardown → 残留核查
# 用法（WSL, root）：bash /mnt/e/dsh_talking/firmware-admission/materials/shadownet/sn35_smoke.sh
# 产物：materials/shadownet/sn35-smoke.log（Agent 读取）
set -u

SELF_DIR=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$SELF_DIR/../.." && pwd)
cd "$REPO" || exit 2

PLAN="$REPO/materials/shadownet/runs/sn35-dryrun/commands.txt"
LOG="$REPO/materials/shadownet/sn35-smoke.log"

[[ "$(id -u)" == "0" ]] || { echo "需要 root：sudo bash $0"; exit 2; }
[[ -r "$PLAN" ]] || { echo "缺计划文件: $PLAN"; exit 2; }

residue() {
  echo "  netns : $(ip netns list | grep -c 'admission-' || true)"
  echo "  veth  : $(ip -o link show | grep -c 'admg\|admh' || true)"
  echo "  nft   : $(nft list tables 2>/dev/null | grep -c 'admission_' || true)"
}

# stub 独占 192.168.0.2：FirmAE 的 tap 还在就先释放，否则地址冲突
release_tap() {
  ip link show tap2_0 >/dev/null 2>&1 || return 0
  echo "[tap] 检测到 tap2_0，释放 FirmAE 以独占 192.168.0.2"
  pkill -f 'scratch/2/run.sh' 2>/dev/null || true
  pkill -f 'qemu-system' 2>/dev/null || true
  sleep 2
  ip link del tap2_0 2>/dev/null || true
}

{
  echo "# SN-3.5 stub smoke $(date -Is)"
  echo "plan: $PLAN"
  echo
  echo "## 0. 前置残留"
  release_tap
  residue

  echo
  echo "## 1. 回放计划（采集 8s）"
  PRE_TEARDOWN_CMD='
    NS=$(grep -m1 "netns add" "$PLAN" | cut -d" " -f4)
    HIF=$(grep -m1 "link add" "$PLAN" | cut -d" " -f4)
    echo "ns=$NS hif=$HIF"
    echo "--- host 侧地址"
    ip -4 -o addr show dev "$HIF"
    echo "--- ns 内地址与路由"
    ip netns exec "$NS" ip -4 -o addr show
    ip netns exec "$NS" ip route
    echo "--- ns 内 http 探测"
    ip netns exec "$NS" curl -sS -o /dev/null -w "http_code=%{http_code}\n" --max-time 5 http://192.168.0.250/
    echo "--- ns 内连通性"
    ip netns exec "$NS" ping -c1 -W2 192.168.0.250 || echo "ping 失败（不致命）"
  ' bash "$SELF_DIR/replay_plan.sh" "$PLAN" 8
  RC=$?
  echo "[replay] exit=$RC"

  echo
  echo "## 2. 产物"
  PCAP="$REPO/data/shadownet/sn35-dryrun/capture.pcap"
  if [[ -s "$PCAP" ]]; then
    echo "pcap: $(stat -c%s "$PCAP") bytes"
    echo "包数: $(tcpdump -r "$PCAP" 2>/dev/null | wc -l)"
    echo "--- 前 8 包"
    tcpdump -r "$PCAP" -nn 2>/dev/null | head -8
  else
    echo "pcap 缺失或为空: $PCAP"
  fi
  echo "--- dnsmasq.log"
  head -20 "$REPO/data/shadownet/sn35-dryrun/dnsmasq.log" 2>/dev/null || echo "无"
  echo "--- http-http.log"
  head -10 "$REPO/data/shadownet/sn35-dryrun/http-http.log" 2>/dev/null || echo "无"
  echo "--- tcpdump.log"
  head -10 "$REPO/data/shadownet/sn35-dryrun/tcpdump.log" 2>/dev/null || echo "无"

  echo
  echo "## 3. teardown 后残留（应全为 0）"
  residue
  echo "--- 遗留进程"
  pgrep -af 'dnsmasq|http.server|tcpdump' | grep -v pgrep || echo "无"

  echo
  echo "## 结论"
  echo "replay_exit=$RC"
} > "$LOG" 2>&1

echo "written: $LOG"
tail -40 "$LOG"
