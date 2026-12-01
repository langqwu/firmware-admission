#!/usr/bin/env bash
# SN-9 验收：同一固件在 campus / enterprise 两种场景各跑一次，输出确定性差异表
# 用法（WSL, root）：bash /mnt/e/dsh_talking/firmware-admission/materials/shadownet/sn9_compare.sh
# 产物：materials/shadownet/sn9-compare.log + materials/shadownet/scenario-compare.md
set -u

SELF_DIR=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$SELF_DIR/../.." && pwd)
cd "$REPO" || exit 2

LOG="$REPO/materials/shadownet/sn9-compare.log"
OUT_MD="$REPO/materials/shadownet/scenario-compare.md"

[[ "$(id -u)" == "0" ]] || { echo "需要 root：sudo bash $0"; exit 2; }

release_tap() {
  # FirmAE 的 tap 会一直占着 192.168.0.2，stub 再绑同一地址会让 dnsmasq 绑错网卡
  pkill -f 'scratch/2/run.sh' 2>/dev/null || true
  pkill -f 'qemu-system' 2>/dev/null || true
  sleep 2
  ip link del tap2_0 2>/dev/null || true
}

release_tap() {
  # FirmAE 的 tap 会一直占着 192.168.0.2，stub 再绑同一地址会让 dnsmasq 绑错网卡
  pkill -f 'scratch/2/run.sh' 2>/dev/null || true
  pkill -f 'qemu-system' 2>/dev/null || true
  sleep 2
  ip link del tap2_0 2>/dev/null || true
}

cleanup_stale() {
  pkill -f 'src.shadownet.services (http|https|ntp)' 2>/dev/null || true
  pkill -f 'dnsmasq .*--listen-address=192.168.0.2' 2>/dev/null || true
  pkill -f 'tcpdump -i adm' 2>/dev/null || true
}

residue() {
  echo "  netns: $(ip netns list | grep -c 'admission-')  veth: $(ip -o link show | grep -c 'admg\|admh')  nft: $(nft list tables 2>/dev/null | grep -c 'admission_')"
}

{
  echo "# SN-9 场景对比 $(date -Is)"
  echo
  echo "## 0. 前置"
  cleanup_stale
  release_tap
  residue

  for name in campus enterprise; do
    echo
    echo "## 1.$name 跑 $name"
    python3 -m src.shadownet run \
      --scenario "configs/scenarios/$name.yaml" \
      --run-id "cmp-$name" \
      --mode netns \
      --capture-s 6 \
      --rounds 2
    echo "[$name] exit=$?"
    sleep 1
  done

  echo
  echo "## 2. 差异表（生成两次，逐字比对）"
  python3 -m src.shadownet compare \
    --left materials/shadownet/runs/cmp-campus \
    --right materials/shadownet/runs/cmp-enterprise \
    --out "$OUT_MD"
  python3 -m src.shadownet compare \
    --left materials/shadownet/runs/cmp-campus \
    --right materials/shadownet/runs/cmp-enterprise \
    --out /tmp/cmp-second.md >/dev/null
  if diff -q "$OUT_MD" /tmp/cmp-second.md >/dev/null; then
    echo "[确定性] 两次输出逐字一致 PASS"
  else
    echo "[确定性] 两次输出不同 FAIL"
    diff "$OUT_MD" /tmp/cmp-second.md | head -10
  fi

  echo
  echo "## 3. 差异表内容"
  cat "$OUT_MD" 2>/dev/null

  echo
  echo "## 4. 两侧判定"
  for name in campus enterprise; do
    echo "--- $name"
    python3 -c "
import json
d = json.load(open('materials/shadownet/runs/cmp-$name/run.json', encoding='utf-8'))
print('verdict', d['decision']['verdict'], 'exposure', round(d['decision']['exposure'], 3), 'evidence', d['evidence'])
print('unknown_action', d['scenario_facts']['unknown_sink_action'])
"
    cat "materials/shadownet/runs/cmp-$name/policy.json" 2>/dev/null
  done

  echo
  echo "## 5. 回滚后残留（应全 0）"
  residue
  echo "--- 遗留进程"; pgrep -af 'shadownet.services|dnsmasq|tcpdump' | grep -v pgrep || echo "无"

  echo
  echo "## 结论 done"
} > "$LOG" 2>&1

echo "written: $LOG"
grep -E "exit=|确定性|verdict|unknown_action|netns:" "$LOG" | head -12
