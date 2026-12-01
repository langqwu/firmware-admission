#!/usr/bin/env bash
# SN-7 验收：策略下发 → 回放（allowed 应通 / denied 应断，n≥3）→ 读 nft 计数 → 回滚 → 残留核查
# 用法（WSL, root）：bash /mnt/e/dsh_talking/firmware-admission/materials/shadownet/sn7_smoke.sh
# 产物：materials/shadownet/sn7-smoke.log（Agent 读取）
set -u

SELF_DIR=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$SELF_DIR/../.." && pwd)
cd "$REPO" || exit 2

RUN_ID=sn7-campus
PLAN_DIR="$REPO/materials/shadownet/runs/$RUN_ID"
PLAN="$PLAN_DIR/commands.txt"
PLAN_JSON="$PLAN_DIR/plan.json"
RUNDIR="$REPO/data/shadownet/$RUN_ID"
LOG="$REPO/materials/shadownet/sn7-smoke.log"
OBS="$RUNDIR/observations.txt"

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

rm -rf "$RUNDIR"
mkdir -p "$RUNDIR"

# 1) 生成带策略的计划（纯函数，不需要 root）
python3 - "$RUN_ID" "$PLAN_DIR" "$RUNDIR" <<'PY' || exit 2
import sys
from pathlib import Path
from src.shadownet import build_command_plan, build_logical_plan, load_scenario
from src.shadownet.backend import DryRunBackend
from src.shadownet.enforce import plan_with_policy

run_id, plan_dir, rundir = sys.argv[1], Path(sys.argv[2]), sys.argv[3]
scenario = load_scenario(Path("configs/scenarios/campus.yaml"))
pcap = f"{rundir}/capture.pcap"
logical = build_logical_plan(scenario, run_id, pcap_path=pcap)
plan = plan_with_policy(build_command_plan(scenario, run_id, pcap_path=pcap), logical)
DryRunBackend(plan_dir).run(plan)
print(f"plan: {len(plan.commands)} commands, policy table={logical.nft_table}")
PY

[[ -r "$PLAN" && -r "$PLAN_JSON" ]] || { echo "计划生成失败"; exit 2; }

eval "$(python3 - "$PLAN_JSON" <<'PY'
import json, sys
meta = json.load(open(sys.argv[1], encoding="utf-8"))["metadata"]
print(
    "NS={namespace} HIF={host_iface} SINK={sink_ip} DENY={deny_sink_ip} UNK={unknown_sink_ip} "
    "HOST={host_ip} VHOST={vhost} TABLE={nft_table}".format(vhost=meta["dns_hosts"][0], **meta)
)
PY
)"
export NS HIF SINK DENY UNK HOST VHOST TABLE OBS RUNDIR

{
  echo "# SN-7 策略回放 $(date -Is)"
  echo "allowed_sink=$SINK deny_sink=$DENY unknown_sink=$UNK table=$TABLE"
  echo
  echo "## 0. 前置"
  cleanup_stale
  release_tap
  residue

  echo
  echo "## 1. 回放（采集 6s，策略已下发）"
  PRE_TEARDOWN_CMD='
    probe() {
      expect=$1; host=$2; port=$3; scheme=$4; ip=$5
      extra=""
      [ "$scheme" = "https" ] && extra="-k"
      code=$(ip netns exec "$NS" curl -sS $extra -o /dev/null -w "%{http_code}" --max-time 2 \
             --resolve "$host:$port:$ip" "$scheme://$host:$port/" 2>/dev/null || echo 000)
      code=${code: -3}
      if [ "$code" = "200" ]; then blocked=0; else blocked=1; fi
      echo "expect=$expect host=$host scheme=$scheme code=$code blocked=$blocked" >> "$OBS"
      echo "  [$expect] $scheme://$host -> code=$code blocked=$blocked"
    }
    for round in 1 2 3; do
      echo "--- round $round"
      probe allow api.vendor.example 80 http "$SINK"
      probe allow api.vendor.example 443 https "$SINK"
      probe deny telemetry.thirdparty.example 80 http "$DENY"
      probe allow collector.random.example 80 http "$UNK"
    done
    echo "--- nft 计数"
    if nft -j list table inet "$TABLE" > "$RUNDIR/nft.json" 2> "$RUNDIR/nft.err"; then
      python3 - "$RUNDIR/nft.json" <<PY
import json, sys
from src.shadownet.enforce import parse_nft_counters
counters = parse_nft_counters(open(sys.argv[1], encoding="utf-8").read())
print(json.dumps(counters, ensure_ascii=False))
for key in ("allow-dns", "allow-allowed", "allow-ntp", "deny-denied", "deny-unknown"):
    print(f"  counter[{key}] = {counters.get(key)}")
PY
      [[ $? -eq 0 ]] || echo "nft 计数解析失败（见 $RUNDIR/nft.json）"
    else
      echo "nft list 失败（见 $RUNDIR/nft.err），跳过计数解析"
    fi
  ' bash "$SELF_DIR/replay_plan.sh" "$PLAN" 6
  RC=$?
  echo "[replay] exit=$RC"

  echo
  echo "## 2. 回放统计"
  if [[ -s "$OBS" ]]; then
    cat "$OBS"
    python3 - "$OBS" <<'PY'
import json, sys
from src.shadownet.enforce import evaluate_replay

rows = []
for line in open(sys.argv[1], encoding="utf-8"):
    row = dict(item.split("=", 1) for item in line.split() if "=" in item)
    if "expect" in row:
        rows.append({"expect": row["expect"], "blocked": row.get("blocked") == "1"})
print("rates:", json.dumps(evaluate_replay(rows).to_dict(), ensure_ascii=False))
PY
  else
    echo "无观测记录"
  fi

  echo
  echo "## 3. 回滚后残留（应全 0）"
  residue
  echo "--- 遗留进程"; pgrep -af 'shadownet.services|dnsmasq|tcpdump' | grep -v pgrep || echo "无"

  echo
  echo "## 结论 replay_exit=$RC"
} > "$LOG" 2>&1

echo "written: $LOG"
grep -E "allowed_sink|\[allow\]|\[deny\]|rates:|netns:|结论|\[replay\]" "$LOG"
exit "$RC"
