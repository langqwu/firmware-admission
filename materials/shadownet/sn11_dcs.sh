#!/usr/bin/env bash
# SN-11 DCS 黄金路径：起 FirmAE 影子设备 → 在 tap 上跑体检 → 静态+运行时合并判定 → 收尾
# 用法（WSL, root）：bash /mnt/e/dsh_talking/firmware-admission/materials/shadownet/sn11_dcs.sh
# 产物：materials/shadownet/sn11-dcs.log + materials/shadownet/runs/dcs-runtime/
set -u

SELF_DIR=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$SELF_DIR/../.." && pwd)
cd "$REPO" || exit 2

FIRMAE="${FIRMAE_DIR:-/home/rmua/t12/FirmAE}"
SCRATCH="${FIRMAE_SCRATCH:-$FIRMAE/scratch/2}"
TAP="${FIRMAE_TAP:-tap2_0}"
GUEST="${FIRMAE_GUEST:-192.168.0.20}"
RUN_ID=dcs-runtime
OUT="$REPO/materials/shadownet/runs/$RUN_ID"
LOG="$REPO/materials/shadownet/sn11-dcs.log"
STATIC="$REPO/materials/evidence_sample_a2.json"

[[ "$(id -u)" == "0" ]] || { echo "需要 root：sudo bash $0"; exit 2; }
[[ -x "$SCRATCH/run.sh" ]] || { echo "找不到 FirmAE scratch: $SCRATCH/run.sh"; exit 2; }

cleanup_stale() {
  pkill -f 'src.shadownet.services (http|https|ntp)' 2>/dev/null || true
  pkill -f 'dnsmasq .*--listen-address=192.168.0.2' 2>/dev/null || true
  pkill -f "tcpdump -i $TAP" 2>/dev/null || true
}

residue() {
  echo "  tap: $(ip -o link show "$TAP" 2>/dev/null | wc -l)  nft: $(nft list tables 2>/dev/null | grep -c 'admission_')  firmAe: $(pgrep -fc 'scratch/2/run.sh|qemu-system' 2>/dev/null || echo 0)"
}

STOP_FIRMAE=0
stop_firmae() {
  [[ "$STOP_FIRMAE" == "1" ]] || return 0
  pkill -f 'scratch/2/run.sh' 2>/dev/null || true
  sleep 3
  pkill -f 'qemu-system' 2>/dev/null || true
}

trap 'stop_firmae' EXIT INT TERM

START=$(date +%s)
{
  echo "# SN-11 DCS 黄金路径 $(date -Is)"
  echo "firmae=$FIRMAE tap=$TAP guest=$GUEST static=$STATIC"
  echo
  echo "## 0. 前置"
  cleanup_stale
  residue

  echo
  echo "## 1. 起 FirmAE 影子设备（复用 scratch 镜像，不重跑网络推断）"
  if ip link show "$TAP" >/dev/null 2>&1; then
    echo "tap 已存在，跳过启动"
  else
    ( cd "$FIRMAE" && setsid ./scratch/2/run.sh > /tmp/dcs_sn11_run.log 2>&1 < /dev/null & )
    STOP_FIRMAE=1
  fi
  for i in $(seq 1 60); do
    ip link show "$TAP" >/dev/null 2>&1 && { echo "tap 就绪（${i}0s）"; break; }
    sleep 5
  done
  ip -4 -o addr show "$TAP" 2>/dev/null || echo "tap 未就绪"

  echo
  echo "## 2. 等 guest 起来（最多 300s）"
  for i in $(seq 1 60); do
    ping -c1 -W2 "$GUEST" >/dev/null 2>&1 && { echo "guest $GUEST 可达（约 $((i*5))s）"; break; }
    sleep 5
  done
  ping -c2 -W2 "$GUEST" 2>&1 | tail -2

  echo
  echo "## 3. 一条命令体检（真设备模式，采集 90s）"
  python3 -m src.shadownet run \
    --scenario configs/scenarios/campus.yaml \
    --run-id "$RUN_ID" \
    --mode netns \
    --tap "$TAP" \
    --firmware A2 \
    --static-evidence "$STATIC" \
    --capture-s 90
  RC=$?
  END=$(date +%s)
  echo "[cli] exit=$RC 用时=$((END - START))s"

  echo
  echo "## 4. 产物"
  ls -l "$OUT" 2>/dev/null || echo "无产物"
  for f in run.json evidence.json decision.json policy.json flows_summary.json; do
    echo "--- $f"; head -c 1500 "$OUT/$f" 2>/dev/null; echo
  done
  echo "--- report.md（前 25 行）"; head -25 "$OUT/report.md" 2>/dev/null

  echo
  echo "## 5. 收尾"
  stop_firmae
  residue
  echo "--- 遗留进程"; pgrep -af 'shadownet.services|dnsmasq|tcpdump' | grep -v pgrep || echo "无"

  echo
  echo "## 结论 cli_exit=$RC"
} > "$LOG" 2>&1

echo "written: $LOG"
grep -E "tap 就绪|guest |\[cli\]|verdict|evidence|netns:|结论|Error|Traceback" "$LOG" | head -20
