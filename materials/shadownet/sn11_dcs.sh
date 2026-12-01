#!/usr/bin/env bash
# SN-11 DCS 黄金路径 v2：起 FirmAE → 注入 DNS/网关 → 跑体检 → 静态+历史运行时+本次运行时合并判定
# 用法（WSL, root）：bash /mnt/e/dsh_talking/firmware-admission/materials/shadownet/sn11_dcs.sh
# 产物：materials/shadownet/sn11-dcs.log + materials/shadownet/runs/dcs-runtime/
set -u

SELF_DIR=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$SELF_DIR/../.." && pwd)
cd "$REPO" || exit 2

FIRMAE="${FIRMAE_DIR:-/home/rmua/t12/FirmAE}"
SCRATCH="${FIRMAE_SCRATCH:-$FIRMAE/scratch/2}"
TAP="${FIRMAE_TAP:-tap2_0}"
ORIG_GUEST=192.168.0.1
NEW_GUEST="${FIRMAE_GUEST:-192.168.0.20}"
CAPTURE_S="${CAPTURE_S:-120}"
RUN_ID=dcs-runtime
OUT="$REPO/materials/shadownet/runs/$RUN_ID"
LOG="$REPO/materials/shadownet/sn11-dcs.log"
STATIC="$REPO/materials/evidence_sample_a2.json"
RUNTIME_HIST="$REPO/materials/evidence_runtime_dcs.json"

[[ "$(id -u)" == "0" ]] || { echo "需要 root：sudo bash $0"; exit 2; }
[[ -x "$SCRATCH/run.sh" ]] || { echo "找不到 FirmAE scratch: $SCRATCH/run.sh"; exit 2; }

cleanup_stale() {
  pkill -f 'src.shadownet.services (http|https|ntp)' 2>/dev/null || true
  pkill -f 'dnsmasq .*--listen-address=192.168.0.2' 2>/dev/null || true
  pkill -f "tcpdump -i $TAP" 2>/dev/null || true
}

residue() {
  echo "  tap: $(ip -o link show "$TAP" 2>/dev/null | wc -l)  nft: $(nft list tables 2>/dev/null | grep -c 'admission_')  firmAe: $(pgrep -fc 'scratch/2/run.sh' 2>/dev/null || echo 0)"
}

STOP_FIRMAE=0
stop_firmae() {
  [[ "$STOP_FIRMAE" == "1" ]] || return 0
  pkill -f 'scratch/2/run.sh' 2>/dev/null || true
  sleep 3
  pkill -f 'qemu-system' 2>/dev/null || true
}
trap 'stop_firmae' EXIT INT TERM

# DCS 摄像头会直接丢 ICMP，ping 不通≠设备没起来；用 Web 端口探测更可靠
probe_http() {  # 打印 3 位状态码，000 表示连不上
  local code
  code=$(curl -s -o /dev/null -m 3 -w '%{http_code}' "http://$1/" 2>/dev/null || echo 000)
  code=${code: -3}
  [[ -z "$code" ]] && code=000
  echo "$code"
}

wait_http() {  # $1=ip $2=轮数（每轮 5s）
  local i code
  for i in $(seq 1 "$2"); do
    code=$(probe_http "$1")
    [[ "$code" != "000" ]] && { echo "$1 可达（HTTP $code，约 $((i * 5))s）"; return 0; }
    sleep 5
  done
  echo "$1 不可达（HTTP 000）"
  return 1
}

guest_alive() {
  [[ "$(probe_http "$ORIG_GUEST")" != "000" ]] || [[ "$(probe_http "$NEW_GUEST")" != "000" ]]
}

START=$(date +%s)
{
  echo "# SN-11 DCS 黄金路径 v2 $(date -Is)"
  echo "firmae=$FIRMAE tap=$TAP guest=$ORIG_GUEST→$NEW_GUEST capture=${CAPTURE_S}s"
  echo
  echo "## 0. 前置"
  cleanup_stale
  residue

  echo
  echo "## 1. 起 FirmAE 影子设备（复用 scratch 镜像）"
  # tap 存在 ≠ 设备活着：上一轮结束时 QEMU 被杀，网卡会残留成“空壳”，必须按可达性判断
  if ip link show "$TAP" >/dev/null 2>&1 && guest_alive; then
    echo "tap 存在且设备可达，跳过启动"
  else
    if ip link show "$TAP" >/dev/null 2>&1; then
      echo "tap 是空壳（设备无响应），先清掉再重启"
      pkill -f 'scratch/2/run.sh' 2>/dev/null || true
      pkill -f 'qemu-system' 2>/dev/null || true
      sleep 5
      # 残留 tap 可能带着上一轮的 .251/.252 地址，删掉让 run.sh 重新建
      ip link del "$TAP" 2>/dev/null || true
      sleep 1
    fi
    FIRMAE_LOG="$REPO/data/shadownet/firmae-run.log"
    mkdir -p "$(dirname "$FIRMAE_LOG")"
    ( cd "$FIRMAE" && setsid ./scratch/2/run.sh > "$FIRMAE_LOG" 2>&1 < /dev/null & )
    echo "FirmAE 日志: $FIRMAE_LOG"
    STOP_FIRMAE=1
  fi
  for i in $(seq 1 60); do
    ip link show "$TAP" >/dev/null 2>&1 && { echo "tap 就绪（$((i * 5))s）"; break; }
    sleep 5
  done
  ip -4 -o addr show "$TAP" 2>/dev/null || echo "tap 未就绪"

  echo
  echo "## 2. 等设备起来（最多 150s）"
  GUEST_OK=0
  wait_http "$ORIG_GUEST" 40 && GUEST_OK=1
  if [[ "$GUEST_OK" == "0" ]]; then
    echo "原始地址不通，试 $NEW_GUEST"
    wait_http "$NEW_GUEST" 12 && GUEST_OK=2
  fi
  if [[ "$GUEST_OK" == "0" ]]; then
    echo "--- qemu 进程"; pgrep -af qemu-system | head -3 || echo "无 qemu"
    echo "--- 邻居表"; ip neigh show dev "$TAP" 2>/dev/null | head -5 || echo "无"
    echo "--- FirmAE 日志尾部"; tail -30 "$REPO/data/shadownet/firmae-run.log" 2>/dev/null || echo "无日志"
  fi

  echo
  echo "## 3. 注入网关/DNS（把设备 DNS 指到 sink，才能观测外联）"
  if [[ "$GUEST_OK" == "1" ]]; then
    bash "$SELF_DIR/dcs_set_dns.sh" 2>&1 | tail -12
    wait_http "$NEW_GUEST" 40 || echo "换址后仍不可达，继续尝试体检"
  else
    echo "设备地址未确认，跳过注入（DNS 可能仍指向外部，取证会偏少）"
  fi

  echo
  echo "## 4. 一条命令体检（真设备模式，采集 ${CAPTURE_S}s）"
  python3 -m src.shadownet run \
    --scenario configs/scenarios/campus.yaml \
    --run-id "$RUN_ID" \
    --mode netns \
    --tap "$TAP" \
    --firmware A2 \
    --static-evidence "$STATIC,$RUNTIME_HIST" \
    --capture-s "$CAPTURE_S"
  RC=$?
  END=$(date +%s)
  echo "[cli] exit=$RC 用时=$((END - START))s"

  echo
  echo "## 5. 产物"
  ls -l "$OUT" 2>/dev/null || echo "无产物"
  echo "--- flows.jsonl（前 10 条）"; head -10 "$OUT/flows.jsonl" 2>/dev/null
  echo "--- flows_summary.json"; cat "$OUT/flows_summary.json" 2>/dev/null
  echo "--- evidence.json"; head -c 2500 "$OUT/evidence.json" 2>/dev/null; echo
  echo "--- decision.json"; cat "$OUT/decision.json" 2>/dev/null
  echo "--- report.md（前 30 行）"; head -30 "$OUT/report.md" 2>/dev/null
  echo "--- dnsmasq 查询数: $(grep -c 'query\[' "$REPO/data/shadownet/$RUN_ID/dnsmasq.log" 2>/dev/null || echo 0)"
  grep "query\[" "$REPO/data/shadownet/$RUN_ID/dnsmasq.log" 2>/dev/null | head -10

  echo
  echo "## 6. 收尾"
  stop_firmae
  residue
  echo "--- 遗留进程"; pgrep -af 'shadownet.services|dnsmasq|tcpdump' | grep -v pgrep || echo "无"

  echo
  echo "## 结论 cli_exit=$RC"
} > "$LOG" 2>&1

echo "written: $LOG"
grep -E "tap 就绪|可达|\[cli\]|verdict|TOKEN_LEN|query\[A\]|netns:|结论" "$LOG" | head -25
