#!/usr/bin/env bash
# S1+S2 真实 netns 验收：建网 → 假服务(HTTP/HTTPS/NTP/DNS) → 抓包 → 探测 → teardown → 残留核查
# 用法（WSL, root）：bash /mnt/e/dsh_talking/firmware-admission/materials/shadownet/sn4_smoke.sh
# 产物：materials/shadownet/sn4-smoke.log（Agent 读取）+ data/shadownet/sn4-dryrun/
set -u

SELF_DIR=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$SELF_DIR/../.." && pwd)
cd "$REPO" || exit 2

RUN_ID=sn4-dryrun
PLAN="$REPO/materials/shadownet/runs/$RUN_ID/commands.txt"
PLAN_JSON="$REPO/materials/shadownet/runs/$RUN_ID/plan.json"
RUNDIR="$REPO/data/shadownet/$RUN_ID"
LOG="$REPO/materials/shadownet/sn4-smoke.log"

[[ "$(id -u)" == "0" ]] || { echo "需要 root：sudo bash $0"; exit 2; }
[[ -r "$PLAN" && -r "$PLAN_JSON" ]] || { echo "缺计划文件，先跑 dry-run"; exit 2; }

eval "$(python3 - "$PLAN_JSON" <<'PY'
import json, sys
meta = json.load(open(sys.argv[1], encoding="utf-8"))["metadata"]
print(
    "NS={namespace} HIF={host_iface} SINK={sink_ip} HOST={host_ip} VHOST={vhost}".format(
        vhost=meta["dns_hosts"][0], **meta
    )
)
PY
)"
export NS HIF SINK HOST VHOST

residue() {
  echo "  netns: $(ip netns list | grep -c 'admission-')  veth: $(ip -o link show | grep -c 'admg\|admh')  nft: $(nft list tables 2>/dev/null | grep -c 'admission_')"
}

# 上一轮如果异常退出（或旧版脚本没收干净子进程），端口会被占住，先清掉自己的残留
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

{
  echo "# SN-4 stub smoke $(date -Is)"
  echo "ns=$NS hif=$HIF host=$HOST sink=$SINK vhost=$VHOST"
  echo
  echo "## 0. 依赖检查"
  if ! python3 -c "import yaml" 2>/dev/null; then
    echo "缺少 python3-yaml（requirements.txt 已声明），尝试安装…"
    DEBIAN_FRONTEND=noninteractive apt-get install -y -q python3-yaml 2>&1 | tail -3
    python3 -c "import yaml" 2>/dev/null || {
      echo "包列表可能过期，先 update 再装"
      DEBIAN_FRONTEND=noninteractive apt-get update -q 2>&1 | tail -2
      DEBIAN_FRONTEND=noninteractive apt-get install -y -q python3-yaml 2>&1 | tail -3
    }
  fi
  python3 -c "import yaml; print('yaml', yaml.__version__)" 2>&1
  echo
  echo "## 0.1 前置残留"
  cleanup_stale
  release_tap
  residue

  echo
  echo "## 1. 回放计划（采集 10s）"
  PRE_TEARDOWN_CMD='
    echo "--- host 侧地址"; ip -4 -o addr show dev "$HIF"
    echo "--- ns 内地址/路由"; ip netns exec "$NS" ip -4 -o addr show; ip netns exec "$NS" ip route
    echo "--- 监听端口"; ss -lntup 2>/dev/null | grep -E ":53 |:80 |:123 |:443 " || echo "无"
    echo "--- HTTP"; ip netns exec "$NS" curl -sS -o /dev/null -w "http=%{http_code}\n" --max-time 5 --resolve "$VHOST:80:$SINK" "http://$VHOST/"
    echo "--- HTTPS"; ip netns exec "$NS" curl -sSk -o /dev/null -w "https=%{http_code}\n" --max-time 5 --resolve "$VHOST:443:$SINK" "https://$VHOST/"
    echo "--- DNS"; ip netns exec "$NS" python3 -m src.shadownet.services dns-probe --server "$HOST" --name "$VHOST"
    echo "--- NTP"; ip netns exec "$NS" python3 -m src.shadownet.services ntp-probe --server "$SINK"
    echo "--- TLS 握手（openssl s_client）"
    timeout 6 openssl s_client -connect "$SINK:443" -servername "$VHOST" </dev/null 2>&1 | grep -E "subject=|Verify return code|TLSv1|Cipher" | head -4
  ' bash "$SELF_DIR/replay_plan.sh" "$PLAN" 10
  RC=$?
  echo "[replay] exit=$RC"

  echo
  echo "## 2. 产物"
  PCAP="$RUNDIR/capture.pcap"
  if [[ -s "$PCAP" ]]; then
    echo "pcap: $(stat -c%s "$PCAP") bytes / $(tcpdump -r "$PCAP" 2>/dev/null | wc -l) 包"
    echo "SNI 明文命中 '$VHOST' 的包行数: $(grep -ac "$VHOST" "$PCAP" || true)"
    tcpdump -r "$PCAP" -nn 2>/dev/null | grep -E "\.80|\.443|\.123|\.53" | head -12
  else
    echo "pcap 缺失或为空"
  fi
  echo "--- 证书"; ls -l "$RUNDIR/certs" 2>/dev/null || echo "无证书目录"
  echo "--- https 日志"; cat "$RUNDIR/https-https.log" 2>/dev/null || echo "无"
  echo "--- http 日志"; cat "$RUNDIR/http-http.log" 2>/dev/null || echo "无"
  echo "--- ntp 日志"; cat "$RUNDIR/ntp-ntp.log" 2>/dev/null || echo "无"
  echo "--- dnsmasq 日志"; tail -12 "$RUNDIR/dnsmasq.log" 2>/dev/null || echo "无"

  echo
  echo "## 3. teardown 后残留（应全 0）"
  residue
  echo "--- 遗留进程"; pgrep -af 'shadownet.services|dnsmasq|tcpdump' | grep -v pgrep || echo "无"

  echo
  echo "## 4. flows 解析（SN-5）"
  if [[ -s "$PCAP" ]]; then
    python3 -m src.shadownet.capture "$PCAP" --out "$RUNDIR/flows.jsonl" --summary
    echo "flows.jsonl 行数: $(wc -l < "$RUNDIR/flows.jsonl" 2>/dev/null || echo 0)"
    echo "--- 前 3 条 flow"
    head -3 "$RUNDIR/flows.jsonl" 2>/dev/null
  else
    echo "无 pcap，跳过 flows 解析"
  fi

  echo
  echo "## 结论 replay_exit=$RC"
} > "$LOG" 2>&1

echo "written: $LOG"
grep -E "^(http|https)=|SNI 明文|netns:|结论|\[replay\]|flows\"|flows.jsonl 行数" "$LOG"
