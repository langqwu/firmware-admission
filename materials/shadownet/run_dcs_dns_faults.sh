#!/usr/bin/env bash
# DCS-960L 受控 DNS 异常窗口。
# 该脚本只运行 FirmAE 影子设备，不接触物理设备或生产网络。
set -u

REPO=/mnt/e/dsh_talking/firmware-admission
FIRMAE=${FIRMAE_DIR:-/home/rmua/t12/FirmAE}
TAP=${FIRMAE_TAP:-tap2_0}
KEEP_RUNNING=${KEEP_RUNNING:-0}
RUN_ID=${RUN_ID:-dcs-p1-dns-faults-$(date +%Y%m%d-%H%M%S)}
OUT="$REPO/materials/shadownet/runs/$RUN_ID"
mkdir -p "$OUT"
cd "$REPO" || exit 2

log() { printf '%s\n' "$*" >> "$OUT/execution.log"; }

cleanup_stale() {
  pkill -f "tcpdump -i $TAP" 2>/dev/null || true
  pkill -f "shadownet.services dns-fault" 2>/dev/null || true
  pkill -f "dnsmasq .*--listen-address=192.168.0.2" 2>/dev/null || true
  pkill -f "qemu-system.*scratch/2" 2>/dev/null || true
  sleep 2
  ip link del "$TAP" 2>/dev/null || true
}

http_code() {
  curl -s -o /dev/null -m 2 -w '%{http_code}' "http://$1/" 2>/dev/null || echo 000
}

detect_host() {
  local i code
  for i in $(seq 1 45); do
    for candidate in 192.168.0.20 192.168.0.1; do
      code=$(http_code "$candidate")
      if [[ "$code" != "000" ]]; then
        echo "$candidate"
        return 0
      fi
    done
    sleep 3
  done
  return 1
}

trigger_query() {
  DCS_HOST="$HOST" NTP_SERVER=ntp1.dlink.com \
    bash materials/shadownet/dcs_set_ntp.sh >> "$OUT/trigger.log" 2>&1 || true
}

run_case() {
  local name=$1
  shift
  local pcap="$OUT/${name}.pcap"
  local text="$OUT/${name}.tcpdump.txt"
  local dns_log="$OUT/${name}.dns.log"
  rm -f "$pcap" "$text" "$dns_log"

  tcpdump -i "$TAP" -U -s 0 -w "$pcap" \
    'udp port 53 or tcp port 443 or tcp port 80 or udp port 123' \
    > "$OUT/${name}.tcpdump.stderr" 2>&1 &
  local capture_pid=$!
  python3 -m src.shadownet.services dns-fault \
    --bind 192.168.0.2 --port 53 --log "$dns_log" "$@" \
    > "$OUT/${name}.dns.stdout" 2> "$OUT/${name}.dns.stderr" &
  local dns_pid=$!
  sleep 1
  trigger_query
  sleep 20
  kill -TERM "$capture_pid" 2>/dev/null || true
  kill -TERM "$dns_pid" 2>/dev/null || true
  wait "$capture_pid" 2>/dev/null || true
  wait "$dns_pid" 2>/dev/null || true
  tcpdump -nn -tttt -r "$pcap" > "$text" 2>/dev/null || true
  local device_re="IP ${HOST//./\\.}\\.[0-9]+ > .*\\."
  {
    echo "## $name"
    echo "- dns_log_lines: $(wc -l < "$dns_log" 2>/dev/null || echo 0)"
    echo "- pcap_lines: $(wc -l < "$text" 2>/dev/null || echo 0)"
    echo "- device_dns_queries: $(grep -c '"peer": "192.168.0.20"' "$dns_log" 2>/dev/null || true)"
    echo "- device_tcp443_packets: $(grep -Ec "${device_re}443:" "$text" 2>/dev/null || true)"
    echo "- device_tcp80_packets: $(grep -Ec "${device_re}80:" "$text" 2>/dev/null || true)"
    echo "- device_ntp123_packets: $(grep -Ec "${device_re}123:" "$text" 2>/dev/null || true)"
  } >> "$OUT/case-metrics.md"
}

capture_pid=
dns_pid=
trap 'kill "$capture_pid" "$dns_pid" 2>/dev/null || true; if [[ "$KEEP_RUNNING" != "1" ]]; then pkill -f "^qemu-system-mips .*scratch/2" 2>/dev/null || true; fi' EXIT INT TERM
: > "$OUT/execution.log"
: > "$OUT/case-metrics.md"
: > "$OUT/trigger.log"

log "started_at=$(date -Is)"
if [[ "$KEEP_RUNNING" == "1" ]]; then
  HOST=${DCS_READY_HOST:-192.168.0.20}
else
  cleanup_stale
  (
    cd "$FIRMAE" &&
    setsid ./scratch/2/run.sh > "$OUT/firmae-run.log" 2>&1 < /dev/null &
  )
  sleep 4
  HOST=$(detect_host) || {
    log "device_not_reachable"
    exit 1
  }
fi
log "device_host=$HOST"

if [[ "$HOST" == "192.168.0.1" ]]; then
  DCS_HOST=192.168.0.1 DCS_NEW_IP=192.168.0.20 \
    bash materials/shadownet/dcs_set_dns.sh >> "$OUT/set-dns.log" 2>&1 || true
  sleep 8
  if [[ "$(http_code 192.168.0.20)" != "000" ]]; then
    HOST=192.168.0.20
  fi
fi
DCS_HOST="$HOST" DCS_NEW_IP="$HOST" \
  bash materials/shadownet/dcs_set_dns.sh >> "$OUT/set-dns.log" 2>&1 || true
if ! grep -q "TOKEN_LEN=32" "$OUT/set-dns.log"; then
  log "dns_configuration_failed"
  exit 1
fi
sleep 3
log "configured_host=$HOST"
log "tap_addrs=$(ip -4 -o addr show "$TAP" 2>/dev/null | tr '\n' ';')"

run_case \
  dns-nxdomain \
  --rule signal.auto.mydlink.com=nxdomain \
  --rule ntp1.dlink.com=nxdomain

run_case \
  dns-wrong-a \
  --rule signal.auto.mydlink.com=wrong_a:203.0.113.250 \
  --rule ntp1.dlink.com=wrong_a:203.0.113.251

run_case \
  dns-rebind \
  --rule signal.auto.mydlink.com=rebind:192.168.0.250,203.0.113.250 \
  --rule ntp1.dlink.com=rebind:192.168.0.250,203.0.113.251

run_case \
  dns-timeout \
  --rule signal.auto.mydlink.com=drop \
  --rule ntp1.dlink.com=drop

if [[ "$KEEP_RUNNING" != "1" ]]; then
  pkill -f "^qemu-system-mips .*scratch/2" 2>/dev/null || true
  sleep 2
  ip link del "$TAP" 2>/dev/null || true
fi

log "finished_at=$(date -Is)"

python3 - "$OUT" "$KEEP_RUNNING" <<'PY'
import hashlib
import json
from pathlib import Path
import re
import sys

root = Path(sys.argv[1])
keep_running = sys.argv[2] == "1"
device_ip = "192.168.0.20"
case_names = ["dns-nxdomain", "dns-wrong-a", "dns-rebind", "dns-timeout"]
cases = []
for name in case_names:
    dns_log = root / f"{name}.dns.log"
    records = []
    if dns_log.exists():
        records = [
            json.loads(line)
            for line in dns_log.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
    device_records = [item for item in records if item.get("peer") == device_ip]
    pcap_text = root / f"{name}.tcpdump.txt"
    text = pcap_text.read_text(encoding="utf-8", errors="replace") if pcap_text.exists() else ""
    device_flows = re.findall(
        rf"IP {re.escape(device_ip)}\.\d+ > ([^:]+)\.(80|443|123):",
        text,
    )
    direct_targets = sorted(
        {f"{target}:{port}" for target, port in device_flows}
    )
    cases.append(
        {
            "name": name,
            "status": "PASS" if device_records else "NO_DEVICE_FLOW",
            "device_dns_queries": len(device_records),
            "query_names": sorted({item.get("name", "") for item in device_records if item.get("name")}),
            "query_modes": sorted({item.get("mode", "") for item in device_records if item.get("mode")}),
            "direct_targets": direct_targets,
            "device_tcp443_packets": sum(port == "443" for _, port in device_flows),
            "device_tcp80_packets": sum(port == "80" for _, port in device_flows),
            "device_ntp123_packets": sum(port == "123" for _, port in device_flows),
        }
    )
device_source_cases = [item["name"] for item in cases if item["device_dns_queries"]]
device_evidence = bool(device_source_cases)
status = "PASS" if all(item["status"] == "PASS" for item in cases) else "PARTIAL" if device_evidence else "FAIL"
payload = {
    "schema": "firmware-admission.dcs-dns-fault-window/1",
    "status": status,
    "evidence_class": "FirmAE-device-source" if device_evidence else "control-plane-only",
    "device_evidence": device_evidence,
    "device_source_cases": device_source_cases,
    "cases": cases,
    "device": {
        "vendor": "D-Link",
        "model": "DCS-960L",
        "firmware": "1.07.102",
        "firmware_sha256": "7cf0fbc9ba0071677fe3cf0b5e7c951e28c1709fed4c946951dd896ff48d9130",
    },
    "environment": {
        "runtime": "FirmAE scratch/2 under WSL2 Ubuntu-22.04",
        "interface": "tap2_0",
        "controlled_dns": "192.168.0.2:53/udp",
    },
    "limitations": [
        "仅覆盖当前 DCS-960L FirmAE 窗口，不代表物理设备。",
        "流量计数用于描述观察窗口，不自动证明 fail-open。",
    ],
    "cleanup": {
        "qemu_exited": not keep_running,
        "kept_running": keep_running,
    },
}
(root / "run.json").write_text(
    json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
    encoding="utf-8",
)
files = sorted(
    p for p in root.iterdir()
    if p.is_file() and p.name != "manifest.sha256"
)
(root / "manifest.sha256").write_text(
    "".join(
        f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}\n"
        for path in files
    ),
    encoding="utf-8",
)
PY

cat "$OUT/case-metrics.md"
