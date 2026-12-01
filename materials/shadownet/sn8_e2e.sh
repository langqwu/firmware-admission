#!/usr/bin/env bash
# SN-8 端到端验收：一条 CLI 命令跑完 建网→服务→抓包→回放→flows→证据→判定→策略→报告→回滚
# 用法（WSL, root）：bash /mnt/e/dsh_talking/firmware-admission/materials/shadownet/sn8_e2e.sh
# 产物：materials/shadownet/sn8-e2e.log（Agent 读取）
set -u

SELF_DIR=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$SELF_DIR/../.." && pwd)
cd "$REPO" || exit 2

RUN_ID=e2e-campus
OUT="$REPO/materials/shadownet/runs/$RUN_ID"
LOG="$REPO/materials/shadownet/sn8-e2e.log"

[[ "$(id -u)" == "0" ]] || { echo "需要 root：sudo bash $0"; exit 2; }

cleanup_stale() {
  pkill -f 'src.shadownet.services (http|https|ntp)' 2>/dev/null || true
  pkill -f 'dnsmasq .*--listen-address=192.168.0.2' 2>/dev/null || true
  pkill -f 'tcpdump -i adm' 2>/dev/null || true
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

residue() {
  echo "  netns: $(ip netns list | grep -c 'admission-')  veth: $(ip -o link show | grep -c 'admg\|admh')  nft: $(nft list tables 2>/dev/null | grep -c 'admission_')"
}

START=$(date +%s)
{
  echo "# SN-8 端到端 $(date -Is)"
  echo
  echo "## 0. 前置"
  cleanup_stale
  release_tap
  residue

  echo
  echo "## 1. 一条命令"
  python3 -m src.shadownet run \
    --scenario configs/scenarios/campus.yaml \
    --run-id "$RUN_ID" \
    --mode netns \
    --firmware A2 \
    --capture-s 6 \
    --rounds 3
  RC=$?
  END=$(date +%s)
  echo "[cli] exit=$RC  用时=$((END - START))s"

  echo
  echo "## 2. 产物清单"
  ls -l "$OUT" 2>/dev/null || echo "无产物目录"

  echo
  echo "## 3. 关键产物"
  for f in run.json verify.json decision.json policy.json flows_summary.json contract.json; do
    echo "--- $f"
    head -c 1200 "$OUT/$f" 2>/dev/null || echo "缺失"
    echo
  done
  echo "--- report.md（前 30 行）"
  head -30 "$OUT/report.md" 2>/dev/null || echo "缺失"
  echo "--- flows.jsonl 行数: $(wc -l < "$OUT/flows.jsonl" 2>/dev/null || echo 0)"
  echo "--- evidence.json 条数: $(python3 -c "import json,sys;print(len(json.load(open('$OUT/evidence.json'))))" 2>/dev/null || echo 0)"

  echo
  echo "## 4. 回滚后残留（应全 0）"
  residue
  echo "--- 遗留进程"; pgrep -af 'shadownet.services|dnsmasq|tcpdump' | grep -v pgrep || echo "无"

  echo
  echo "## 结论 cli_exit=$RC"
} > "$LOG" 2>&1

echo "written: $LOG"
grep -E "\[cli\]|verdict=|false_block_rate|netns:|结论|缺失" "$LOG" | head -20
