#!/usr/bin/env bash
# DCS-960L 受控 NTP 偏移、超时与恢复窗口。
# 只运行 FirmAE 影子设备，不接触物理设备、生产网络或真实厂商云。
set -u

REPO=/mnt/e/dsh_talking/firmware-admission
FIRMAE=${FIRMAE_DIR:-/home/rmua/t12/FirmAE}
TAP=${FIRMAE_TAP:-tap2_0}
HOST=${DCS_READY_HOST:-192.168.0.20}
PHASE_SECONDS=${PHASE_SECONDS:-24}
OFFSET_SECONDS=${OFFSET_SECONDS:-120}
KEEP_RUNNING=${KEEP_RUNNING:-0}
IMAGE_PATH=${IMAGE_PATH:-$FIRMAE/scratch/2/image.raw}
IMAGE_BACKUP=${IMAGE_BACKUP:-}
RUN_ID=${RUN_ID:-dcs-p1-ntp-faults-$(date +%Y%m%d-%H%M%S)}
OUT="$REPO/materials/shadownet/runs/$RUN_ID"

mkdir -p "$OUT"
cd "$REPO" || exit 2

log() { printf '%s\n' "$*" >> "$OUT/execution.log"; }
http_code() {
  curl -s -o /dev/null -m 3 -w '%{http_code}' "http://$1/" 2>/dev/null || echo 000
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

dns_pid=
ntp_pid=
capture_pid=
qemu_started=0

stop_ntp() {
  kill "$ntp_pid" 2>/dev/null || true
  wait "$ntp_pid" 2>/dev/null || true
  ntp_pid=
}

stop_capture() {
  kill "$capture_pid" 2>/dev/null || true
  wait "$capture_pid" 2>/dev/null || true
  capture_pid=
}

cleanup() {
  stop_ntp
  stop_capture
  kill "$dns_pid" 2>/dev/null || true
  wait "$dns_pid" 2>/dev/null || true
  dns_pid=
  if [[ "$KEEP_RUNNING" != "1" && "$qemu_started" == "1" ]]; then
    pkill -f '^qemu-system-mips .*scratch/2' 2>/dev/null || true
    sleep 3
    ip link del "$TAP" 2>/dev/null || true
    if [[ -n "$IMAGE_BACKUP" && -f "$IMAGE_BACKUP" ]]; then
      cp --reflink=auto --preserve=mode "$IMAGE_BACKUP" "$IMAGE_PATH"
    fi
    sha256sum "$IMAGE_PATH" > "$OUT/image-after.sha256" 2>/dev/null || true
  fi
}
trap cleanup EXIT INT TERM

: > "$OUT/execution.log"
: > "$OUT/phases.jsonl"
: > "$OUT/trigger.log"
log "started_at=$(date -Is)"
log "tap=$TAP"
log "initial_host=$HOST"
log "phase_seconds=$PHASE_SECONDS"
log "offset_seconds=$OFFSET_SECONDS"
log "keep_running=$KEEP_RUNNING"
log "image_path=$IMAGE_PATH"
log "image_backup=$IMAGE_BACKUP"

if [[ -f "$IMAGE_PATH" ]]; then
  sha256sum "$IMAGE_PATH" > "$OUT/image-before.sha256"
fi

cleanup_stale() {
  pkill -f "tcpdump -i $TAP" 2>/dev/null || true
  pkill -f "shadownet.services dns-fault" 2>/dev/null || true
  pkill -f "shadownet.services ntp --bind 192.168.0.2" 2>/dev/null || true
  pkill -f '^qemu-system-mips .*scratch/2' 2>/dev/null || true
  sleep 2
  ip link del "$TAP" 2>/dev/null || true
}

if [[ "$KEEP_RUNNING" == "1" ]]; then
  if [[ "$(http_code "$HOST")" == "000" ]]; then
    log "device_not_reachable"
    exit 1
  fi
else
  cleanup_stale
  (
    cd "$FIRMAE" &&
    setsid ./scratch/2/run.sh > "$OUT/firmae-run.log" 2>&1 < /dev/null &
  )
  qemu_started=1
  sleep 4
  HOST=$(detect_host) || {
    log "device_not_reachable"
    exit 1
  }
fi
log "observed_host=$HOST"

if [[ "$HOST" == "192.168.0.1" ]]; then
  DCS_HOST=192.168.0.1 DCS_NEW_IP=192.168.0.20 \
    bash materials/shadownet/dcs_set_dns.sh >> "$OUT/set-dns.log" 2>&1 || true
  sleep 8
  if [[ "$(http_code 192.168.0.20)" != "000" ]]; then
    HOST=192.168.0.20
  fi
fi
DCS_HOST="$HOST" DCS_NEW_IP="$HOST" \
  bash materials/shadownet/dcs_set_dns.sh >> "$OUT/set-dns-final.log" 2>&1 || true
if ! grep -q 'TOKEN_LEN=32' "$OUT/set-dns-final.log"; then
  log "dns_configuration_failed"
  exit 1
fi
sleep 3
if [[ "$(http_code "$HOST")" == "000" ]]; then
  log "configured_device_not_reachable"
  exit 1
fi
log "configured_host=$HOST"
log "tap_addrs=$(ip -4 -o addr show "$TAP" 2>/dev/null | tr '\n' ';')"

python3 -m src.shadownet.services dns-fault \
  --bind 192.168.0.2 --port 53 --log "$OUT/dns.log" \
  --rule ntp1.dlink.com=a:192.168.0.2 \
  --rule signal.auto.mydlink.com=a:192.168.0.2 \
  > "$OUT/dns.stdout" 2> "$OUT/dns.stderr" &
dns_pid=$!
sleep 1

trigger_ntp() {
  DCS_HOST="$HOST" NTP_SERVER=ntp1.dlink.com \
    bash materials/shadownet/dcs_set_ntp.sh >> "$OUT/trigger.log" 2>&1 || true
}

read_time() {
  curl -u admin: -s -m 10 \
    "http://$HOST/time_data.asp?1" -o "$OUT/$1.asp"
}

start_ntp() {
  local phase=$1
  local mode=$2
  local offset=${3:-0}
  stop_ntp
  python3 -m src.shadownet.services ntp \
    --bind 192.168.0.2 --port 123 --mode "$mode" \
    --offset-s "$offset" --offset-from-request \
    --log "$OUT/$phase.ntp.log" \
    > "$OUT/$phase.ntp.stdout" 2> "$OUT/$phase.ntp.stderr" &
  ntp_pid=$!
  sleep 1
}

run_phase() {
  local phase=$1
  local mode=$2
  local offset=${3:-0}
  local start end

  read_time "$phase.before"
  start_ntp "$phase" "$mode" "$offset"
  tcpdump -i "$TAP" -U -s 0 -w "$OUT/$phase.pcap" \
    "ip host $HOST" > "$OUT/$phase.tcpdump.stderr" 2>&1 &
  capture_pid=$!
  sleep 1

  start=$(date +%Y-%m-%dT%H:%M:%S.%3N%:z)
  trigger_ntp
  sleep "$PHASE_SECONDS"
  end=$(date +%Y-%m-%dT%H:%M:%S.%3N%:z)
  read_time "$phase.after"

  stop_capture
  tcpdump -nn -tttt -r "$OUT/$phase.pcap" > "$OUT/$phase.tcpdump.txt" 2>/dev/null || true
  printf '{"phase":"%s","mode":"%s","offset_s":%s,"start":"%s","end":"%s"}\n' \
    "$phase" "$mode" "$offset" "$start" "$end" >> "$OUT/phases.jsonl"
}

run_phase sync-pre sync 0
run_phase offset offset "$OFFSET_SECONDS"
run_phase timeout timeout 0
run_phase recovery sync 0

cleanup
trap - EXIT INT TERM
log "finished_at=$(date -Is)"

python3 - "$OUT" "$HOST" "$PHASE_SECONDS" "$OFFSET_SECONDS" "$KEEP_RUNNING" "$qemu_started" <<'PY'
import base64
import hashlib
import ipaddress
import json
from datetime import datetime
from pathlib import Path
import re
import sys

root = Path(sys.argv[1])
device_ip = sys.argv[2]
phase_seconds = float(sys.argv[3])
offset_seconds = float(sys.argv[4])
keep_running = sys.argv[5] == "1"
qemu_started = sys.argv[6] == "1"
phase_names = ["sync-pre", "offset", "timeout", "recovery"]


def read_jsonl(path: Path) -> list[dict]:
    if not path.is_file():
        return []
    rows = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if not line.strip():
            continue
        try:
            value = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(value, dict):
            rows.append(value)
    return rows


def parse_device_time(path: Path) -> dict | None:
    if not path.is_file():
        return None
    text = path.read_text(encoding="utf-8", errors="replace")
    values = {}
    for name in ("CameraDate", "CameraTime", "NTPServer", "TimeSyncType"):
        match = re.search(
            rf'var {name}=decodeBase64\("([^"]*)"\)',
            text,
        )
        if not match:
            return None
        try:
            values[name] = base64.b64decode(match.group(1)).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            return None
    try:
        moment = datetime.strptime(
            f"{values['CameraDate']} {values['CameraTime']}",
            "%Y/%m/%d %H:%M:%S",
        )
    except ValueError:
        return None
    return {
        "timestamp": moment.isoformat(timespec="seconds"),
        "ntp_server": values["NTPServer"],
        "time_sync_type": values["TimeSyncType"],
        "raw_ref": path.name,
    }


def parse_time_pair(phase: str) -> dict:
    before = parse_device_time(root / f"{phase}.before.asp")
    after = parse_device_time(root / f"{phase}.after.asp")
    delta = None
    if before and after:
        delta = round(
            (
                datetime.fromisoformat(after["timestamp"])
                - datetime.fromisoformat(before["timestamp"])
            ).total_seconds(),
            3,
        )
    return {"before": before, "after": after, "observed_delta_s": delta}


line_re = re.compile(
    r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d+ "
    r"IP (?P<src>\d+\.\d+\.\d+\.\d+)\.(?P<sport>\d+) > "
    r"(?P<dst>\d+\.\d+\.\d+\.\d+)\.(?P<dport>\d+):"
)


def is_external(host: str) -> bool:
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return True
    if address.is_private or address.is_loopback or address.is_link_local or address.is_multicast:
        return False
    return address.is_global


def parse_flows(phase: str) -> dict:
    path = root / f"{phase}.tcpdump.txt"
    endpoints: set[str] = set()
    external: set[str] = set()
    protocols: set[str] = set()
    ports: set[int] = set()
    counts: dict[str, int] = {}
    initiations = 0
    packets = 0
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        match = line_re.match(line)
        if not match or match.group("src") != device_ip:
            continue
        proto = "tcp" if "Flags" in line else "udp"
        if proto == "tcp" and "Flags [S]" not in line:
            continue
        packets += 1
        initiations += 1
        dst = match.group("dst")
        dport = int(match.group("dport"))
        key = f"{dst}:{dport}/{proto}"
        endpoints.add(key)
        protocols.add(proto)
        ports.add(dport)
        counts[key] = counts.get(key, 0) + 1
        if is_external(dst):
            external.add(key)
    return {
        "source_packets": packets,
        "initiations": initiations,
        "endpoints": sorted(endpoints),
        "external_endpoints": sorted(external),
        "protocols": sorted(protocols),
        "ports": sorted(ports),
        "endpoint_packet_counts": dict(sorted(counts.items())),
        "raw_ref": path.name,
    }


phases = {}
for name in phase_names:
    ntp_records = read_jsonl(root / f"{name}.ntp.log")
    device_ntp = [item for item in ntp_records if item.get("peer") == device_ip]
    phases[name] = {
        "device_time": parse_time_pair(name),
        "ntp": {
            "requests": len(device_ntp),
            "responses": sum(item.get("dropped") is False for item in device_ntp),
            "dropped": sum(item.get("dropped") is True for item in device_ntp),
            "raw_ref": f"{name}.ntp.log",
        },
        "flows": parse_flows(name),
    }

pre_endpoints = set(phases["sync-pre"]["flows"]["endpoints"])
recovery_endpoints = set(phases["recovery"]["flows"]["endpoints"])
pre_external = set(phases["sync-pre"]["flows"]["external_endpoints"])
recovery_external = set(phases["recovery"]["flows"]["external_endpoints"])
new_endpoints = sorted(recovery_endpoints - pre_endpoints)
new_external = sorted(recovery_external - pre_external)
new_protocols = sorted(
    set(phases["recovery"]["flows"]["protocols"])
    - set(phases["sync-pre"]["flows"]["protocols"])
)
new_ports = sorted(
    set(phases["recovery"]["flows"]["ports"])
    - set(phases["sync-pre"]["flows"]["ports"])
)
policy_before = sorted(f"permit {item}" for item in pre_endpoints)
policy_after = sorted(f"permit {item}" for item in recovery_endpoints)
policy_added = sorted(set(policy_after) - set(policy_before))

pre_delta = phases["sync-pre"]["device_time"]["observed_delta_s"]
offset_delta = phases["offset"]["device_time"]["observed_delta_s"]
timeout_delta = phases["timeout"]["device_time"]["observed_delta_s"]
recovery_delta = phases["recovery"]["device_time"]["observed_delta_s"]
tolerance = 15.0
offset_applied = (
    offset_delta is not None
    and abs(offset_delta - (phase_seconds + offset_seconds)) <= tolerance
)
timeout_tracking = (
    timeout_delta is not None
    and abs(timeout_delta - phase_seconds) <= tolerance
)
recovery_tracking = (
    recovery_delta is not None
    and abs(recovery_delta - phase_seconds) <= tolerance
)

device_evidence = bool(
    phases["sync-pre"]["ntp"]["requests"]
    and phases["recovery"]["ntp"]["requests"]
)
timeout_observed = phases["timeout"]["ntp"]["dropped"] > 0
recovery_response = phases["recovery"]["ntp"]["responses"] > 0
no_expansion = not (
    new_endpoints or new_external or new_protocols or new_ports or policy_added
)

if (
    device_evidence
    and offset_applied
    and timeout_observed
    and recovery_response
    and recovery_tracking
    and no_expansion
):
    status = "PASS"
elif device_evidence:
    status = "PARTIAL"
else:
    status = "FAIL"

payload = {
    "schema": "firmware-admission.dcs-ntp-fault-window/1",
    "status": status,
    "evidence_class": "FirmAE-device-source" if device_evidence else "control-plane-only",
    "device_evidence": device_evidence,
    "device": {
        "source_ip": device_ip,
        "vendor": "D-Link",
        "model": "DCS-960L",
        "firmware": "1.07.102",
        "firmware_sha256": "7cf0fbc9ba0071677fe3cf0b5e7c951e28c1709fed4c946951dd896ff48d9130",
    },
    "controlled_services": {
        "dns": "192.168.0.2:53/udp",
        "ntp": "192.168.0.2:123/udp",
    },
    "phases": phases,
    "time_fault_checks": {
        "offset_seconds_requested": offset_seconds,
        "offset_observed_s": offset_delta,
        "offset_applied": offset_applied,
        "timeout_tracking_s": timeout_delta,
        "timeout_device_clock_continued": timeout_tracking,
        "recovery_tracking_s": recovery_delta,
        "recovery_device_clock_continued": recovery_tracking,
        "recovery_ntp_response_observed": recovery_response,
        "tolerance_s": tolerance,
    },
    "comparison": {
        "new_endpoints_after_recovery": new_endpoints,
        "new_external_endpoints_after_recovery": new_external,
        "new_protocols_after_recovery": new_protocols,
        "new_ports_after_recovery": new_ports,
        "policy_candidates_before": policy_before,
        "policy_candidates_after": policy_after,
        "policy_candidates_added": policy_added,
        "no_endpoint_expansion": not new_endpoints,
        "no_external_expansion": not new_external,
        "no_protocol_expansion": not new_protocols,
        "no_port_expansion": not new_ports,
        "no_policy_expansion": not policy_added,
    },
    "limitations": [
        "仅覆盖当前 DCS-960L FirmAE 影子设备，不代表物理设备、真实厂商 NTP 或生产网络。",
        "offset 模式以设备请求的 transmit 时间戳为基准，用于隔离仿真环境的时钟基线差异；该模式只证明设备对受控时间扰动的反应。",
        "PASS 只表示本次四阶段窗口观察到偏移、超时、恢复响应且恢复后端点集合未扩张，不证明长期稳定性。",
    ],
    "cleanup": {
        "qemu_started_by_script": qemu_started,
        "qemu_exited": not keep_running and qemu_started,
        "kept_running": keep_running,
    },
}
(root / "run.json").write_text(
    json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
    encoding="utf-8",
)
(root / "README.md").write_text(
    "\n".join(
        [
            "# DCS-960L 受控 NTP 时间扰动窗口",
            "",
            f"- 状态：**{status}**",
            f"- 设备源 NTP 证据：**{str(device_evidence).lower()}**",
            f"- 偏移请求：**{offset_seconds:g}s**；观测：**{offset_delta}s**；已应用：**{str(offset_applied).lower()}**",
            f"- 超时阶段设备请求：**{phases['timeout']['ntp']['requests']}**；静默丢包记录：**{phases['timeout']['ntp']['dropped']}**",
            f"- 恢复阶段设备请求/响应：**{phases['recovery']['ntp']['requests']}/{phases['recovery']['ntp']['responses']}**",
            f"- 恢复后新增端点/外部端点/协议/端口/策略候选：**{len(new_endpoints)}/{len(new_external)}/{len(new_protocols)}/{len(new_ports)}/{len(policy_added)}**",
            "",
            "本目录只记录 FirmAE 影子设备实验，不外推为物理设备或真实厂商网络结论。"
            "偏移模式以设备请求携带的时间戳为基准，避免 2019 年模拟时钟与宿主 2026 年时钟的巨幅差异掩盖设备行为。",
            "",
        ]
    ),
    encoding="utf-8",
)
files = sorted(
    path
    for path in root.iterdir()
    if path.is_file() and path.name != "manifest.sha256"
)
(root / "manifest.sha256").write_text(
    "".join(
        f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}\n"
        for path in files
    ),
    encoding="utf-8",
)
print(json.dumps(payload, ensure_ascii=False, indent=2))
PY
