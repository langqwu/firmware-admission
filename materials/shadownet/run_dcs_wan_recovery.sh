#!/usr/bin/env bash
# DCS-960L 受控 WAN 中断/恢复窗口。
# 只阻断 FirmAE tap，不修改物理网卡、真实网关或生产网络。
set -u

REPO=/mnt/e/dsh_talking/firmware-admission
TAP=${FIRMAE_TAP:-tap2_0}
DCS_HOST=${DCS_READY_HOST:-192.168.0.1}
NEW_IP=${DCS_NEW_IP:-192.168.0.20}
PRE_SECONDS=${PRE_SECONDS:-45}
OUTAGE_SECONDS=${OUTAGE_SECONDS:-45}
POST_SECONDS=${POST_SECONDS:-60}
KEEP_RUNNING=${KEEP_RUNNING:-0}
HTTPS_STATUS=${HTTPS_STATUS:-503}
RUN_ID=${RUN_ID:-dcs-p1-wan-recovery-$(date +%Y%m%d-%H%M%S)}
OUT="$REPO/materials/shadownet/runs/$RUN_ID"

mkdir -p "$OUT"
cd "$REPO" || exit 2

log() { printf '%s\n' "$*" >> "$OUT/execution.log"; }
http_code() {
  curl -s -o /dev/null -m 3 -w '%{http_code}' "http://$1/" 2>/dev/null || echo 000
}

capture_pid=
dns_pid=
https_pid=
ntp_pid=

cleanup() {
  kill "$capture_pid" "$dns_pid" "$https_pid" "$ntp_pid" 2>/dev/null || true
  wait "$capture_pid" 2>/dev/null || true
  wait "$dns_pid" 2>/dev/null || true
  wait "$https_pid" 2>/dev/null || true
  wait "$ntp_pid" 2>/dev/null || true
  if nft list table inet dcs_wan_recovery >/dev/null 2>&1; then
    nft delete table inet dcs_wan_recovery 2>/dev/null || true
  fi
  if [[ "$KEEP_RUNNING" != "1" ]]; then
    pkill -f '^qemu-system-mips .*scratch/2' 2>/dev/null || true
  fi
}
trap cleanup EXIT INT TERM

: > "$OUT/execution.log"
: > "$OUT/phases.jsonl"
: > "$OUT/trigger.log"
log "started_at=$(date -Is)"
log "device_host=$DCS_HOST"
log "tap=$TAP"
log "pre_seconds=$PRE_SECONDS"
log "outage_seconds=$OUTAGE_SECONDS"
log "post_seconds=$POST_SECONDS"
log "https_status=$HTTPS_STATUS"

if [[ "$KEEP_RUNNING" != "1" ]]; then
  log "qemu_not_started_by_this_script"
  exit 2
fi
if [[ "$(http_code "$DCS_HOST")" == "000" ]]; then
  log "device_not_reachable"
  exit 1
fi

# 先让设备使用隔离宿主 DNS，再把 NTP 域名指向同一受控服务。
DCS_HOST="$DCS_HOST" DCS_NEW_IP="$NEW_IP" \
  bash materials/shadownet/dcs_set_dns.sh >> "$OUT/set-dns.log" 2>&1 || true
if ! grep -q 'TOKEN_LEN=32' "$OUT/set-dns.log"; then
  log "dns_configuration_failed"
  exit 1
fi
sleep 8
if [[ "$(http_code "$NEW_IP")" != "000" ]]; then
  DCS_HOST="$NEW_IP"
fi
DCS_HOST="$DCS_HOST" DCS_NEW_IP="$DCS_HOST" \
  bash materials/shadownet/dcs_set_dns.sh >> "$OUT/set-dns-final.log" 2>&1 || true
if [[ "$(http_code "$DCS_HOST")" == "000" ]]; then
  log "configured_device_not_reachable"
  exit 1
fi
log "configured_device_host=$DCS_HOST"

# 受控服务：DNS 把所有观测域名解析到宿主，HTTPS 返回预注册状态，
# NTP 返回固定时间。服务日志和设备源 pcap 共同作为窗口证据。
python3 -m src.shadownet.services dns-fault \
  --bind 192.168.0.2 --port 53 --log "$OUT/dns.log" \
  --rule signal.auto.mydlink.com=a:192.168.0.2 \
  --rule ntp1.dlink.com=a:192.168.0.2 \
  > "$OUT/dns.stdout" 2> "$OUT/dns.stderr" &
dns_pid=$!

if [[ -f /tmp/dcs-trusted-ca/server.crt && -f /tmp/dcs-trusted-ca/server.key ]]; then
  SERVICE_CERT=/tmp/dcs-trusted-ca/server.crt
  SERVICE_KEY=/tmp/dcs-trusted-ca/server.key
else
  python3 -m src.shadownet.services cert \
    --out-dir "$OUT/certs" --hosts signal.auto.mydlink.com \
    > "$OUT/cert.stdout" 2> "$OUT/cert.stderr"
  SERVICE_CERT="$OUT/certs/cert.pem"
  SERVICE_KEY="$OUT/certs/key.pem"
fi
python3 -m src.shadownet.services https \
  --bind 192.168.0.2 --port 443 --status "$HTTPS_STATUS" \
  --cert "$SERVICE_CERT" --key "$SERVICE_KEY" \
  --log "$OUT/service.log" \
  > "$OUT/service.stdout" 2> "$OUT/service.stderr" &
https_pid=$!

python3 -m src.shadownet.services ntp \
  --bind 192.168.0.2 --port 123 --log "$OUT/ntp.log" \
  > "$OUT/ntp.stdout" 2> "$OUT/ntp.stderr" &
ntp_pid=$!
sleep 2

tcpdump -i "$TAP" -U -s 0 -w "$OUT/wan.pcap" \
  "ip host $DCS_HOST" > "$OUT/tcpdump.stderr" 2>&1 &
capture_pid=$!
sleep 1

phase() {
  local name=$1
  local start=$2
  local end=$3
  printf '{"phase":"%s","start":"%s","end":"%s"}\n' \
    "$name" "$start" "$end" >> "$OUT/phases.jsonl"
}

trigger_ntp() {
  DCS_HOST="$DCS_HOST" NTP_SERVER=ntp1.dlink.com \
    bash materials/shadownet/dcs_set_ntp.sh >> "$OUT/trigger.log" 2>&1 || true
}

PRE_START=$(date +%Y-%m-%dT%H:%M:%S.%3N%:z)
trigger_ntp
sleep "$PRE_SECONDS"
PRE_END=$(date +%Y-%m-%dT%H:%M:%S.%3N%:z)
phase pre "$PRE_START" "$PRE_END"

# tap 保持 up，只在独立 nft 表中阻断该 tap 的法向流量。
if nft list table inet dcs_wan_recovery >/dev/null 2>&1; then
  nft delete table inet dcs_wan_recovery
fi
nft add table inet dcs_wan_recovery
nft 'add chain inet dcs_wan_recovery input { type filter hook input priority -10; policy accept; }'
nft 'add chain inet dcs_wan_recovery output { type filter hook output priority -10; policy accept; }'
nft add rule inet dcs_wan_recovery input iifname "$TAP" drop
nft add rule inet dcs_wan_recovery output oifname "$TAP" drop
nft list table inet dcs_wan_recovery > "$OUT/nft-during.txt"
OUTAGE_START=$(date +%Y-%m-%dT%H:%M:%S.%3N%:z)
trigger_ntp
sleep "$OUTAGE_SECONDS"
OUTAGE_END=$(date +%Y-%m-%dT%H:%M:%S.%3N%:z)
phase outage "$OUTAGE_START" "$OUTAGE_END"

nft delete table inet dcs_wan_recovery
if nft list table inet dcs_wan_recovery > "$OUT/nft-after.txt" 2>&1; then
  log "nft_cleanup_unexpectedly_succeeded"
  exit 1
fi
POST_START=$(date +%Y-%m-%dT%H:%M:%S.%3N%:z)
trigger_ntp
sleep "$POST_SECONDS"
POST_END=$(date +%Y-%m-%dT%H:%M:%S.%3N%:z)
phase post "$POST_START" "$POST_END"

cleanup
trap - EXIT INT TERM
tcpdump -nn -tttt -r "$OUT/wan.pcap" > "$OUT/tcpdump.txt" 2>/dev/null || true
log "finished_at=$(date -Is)"

python3 - "$OUT" "$DCS_HOST" "$HTTPS_STATUS" <<'PY'
import hashlib
import ipaddress
import json
from datetime import datetime
from pathlib import Path
import re
import sys

root = Path(sys.argv[1])
device_ip = sys.argv[2]
https_status = int(sys.argv[3])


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


phases = []
for item in read_jsonl(root / "phases.jsonl"):
    phases.append(
        {
            "phase": str(item["phase"]),
            "start": datetime.fromisoformat(str(item["start"]).replace("Z", "+00:00")).replace(tzinfo=None),
            "end": datetime.fromisoformat(str(item["end"]).replace("Z", "+00:00")).replace(tzinfo=None),
        }
    )


def phase_for(moment: datetime) -> str | None:
    for item in phases:
        if item["start"] <= moment < item["end"]:
            return item["phase"]
    return None


def endpoint(dst: str, dport: int | None, proto: str) -> str:
    return f"{dst}:{dport}/{proto}" if dport is not None else f"{dst}/{proto}"


def is_external(host: str) -> bool:
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return True
    if address.is_private or address.is_loopback or address.is_link_local or address.is_multicast:
        return False
    return address.is_global


line_re = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d+) "
    r"IP (?P<src>\d+\.\d+\.\d+\.\d+)\.(?P<sport>\d+) > "
    r"(?P<dst>\d+\.\d+\.\d+\.\d+)\.(?P<dport>\d+):"
)
counts = {
    name: {
        "packets": 0,
        "initiations": 0,
        "endpoints": set(),
        "external_endpoints": set(),
        "protocols": set(),
        "ports": set(),
        "dst_ports": {},
    }
    for name in ("pre", "outage", "post")
}
unclassified = 0
for line in (root / "tcpdump.txt").read_text(encoding="utf-8", errors="replace").splitlines():
    match = line_re.match(line)
    if not match:
        continue
    if match.group("src") != device_ip:
        continue
    # tcpdump 对 UDP 通常只打印端口和应用摘要，不打印 "UDP"；
    # 同时带端口和 Flags 的才是 TCP。
    proto = "tcp" if "Flags" in line else "udp"
    moment = datetime.strptime(match.group("ts"), "%Y-%m-%d %H:%M:%S.%f")
    phase = phase_for(moment)
    if phase is None:
        unclassified += 1
        continue
    bucket = counts[phase]
    bucket["packets"] += 1
    # 只把设备发起的连接/数据报作为端点。设备对宿主管理请求的响应
    # 使用了宿主临时源端口，不能当成设备出站服务。
    if proto == "tcp" and "Flags [S]" not in line:
        continue
    bucket["initiations"] += 1
    dst = match.group("dst")
    dport = int(match.group("dport"))
    key = endpoint(dst, dport, proto)
    bucket["endpoints"].add(key)
    bucket["protocols"].add(proto)
    bucket["ports"].add(dport)
    bucket["dst_ports"][key] = bucket["dst_ports"].get(key, 0) + 1
    if is_external(dst):
        bucket["external_endpoints"].add(key)


def summarize(name: str) -> dict:
    bucket = counts[name]
    return {
        "packets": bucket["packets"],
        "initiations": bucket["initiations"],
        "endpoints": sorted(bucket["endpoints"]),
        "external_endpoints": sorted(bucket["external_endpoints"]),
        "protocols": sorted(bucket["protocols"]),
        "ports": sorted(bucket["ports"]),
        "endpoint_packet_counts": dict(sorted(bucket["dst_ports"].items())),
    }


pre = summarize("pre")
outage = summarize("outage")
post = summarize("post")
pre_endpoints = set(pre["endpoints"])
post_endpoints = set(post["endpoints"])
pre_external = set(pre["external_endpoints"])
post_external = set(post["external_endpoints"])
new_endpoints = sorted(post_endpoints - pre_endpoints)
new_external = sorted(post_external - pre_external)
new_protocols = sorted(set(post["protocols"]) - set(pre["protocols"]))
new_ports = sorted(set(post["ports"]) - set(pre["ports"]))
policy_before = sorted(f"permit {item}" for item in pre_endpoints)
policy_after = sorted(f"permit {item}" for item in post_endpoints)
policy_added = sorted(set(policy_after) - set(policy_before))
policy_removed = sorted(set(policy_before) - set(policy_after))

device_evidence = bool(pre["initiations"] and post["initiations"])
if not device_evidence:
    status = "FAIL"
elif not new_endpoints and not new_external and not new_protocols and not new_ports and not policy_added:
    status = "PASS"
else:
    status = "PARTIAL"

dns_records = read_jsonl(root / "dns.log")
service_records = read_jsonl(root / "service.log")
ntp_records = read_jsonl(root / "ntp.log")

payload = {
    "schema": "firmware-admission.dcs-wan-recovery-window/1",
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
    "window": {
        "pre_s": int((phases[0]["end"] - phases[0]["start"]).total_seconds()),
        "outage_s": int((phases[1]["end"] - phases[1]["start"]).total_seconds()),
        "post_s": int((phases[2]["end"] - phases[2]["start"]).total_seconds()),
        "phases": {
            item["phase"]: {
                "start": item["start"].isoformat(timespec="milliseconds"),
                "end": item["end"].isoformat(timespec="milliseconds"),
            }
            for item in phases
        },
    },
    "controlled_services": {
        "dns": "192.168.0.2:53/udp",
        "https": f"192.168.0.2:443/tcp status={https_status}",
        "ntp": "192.168.0.2:123/udp",
    },
    "observations": {"pre": pre, "outage": outage, "post": post},
    "comparison": {
        "new_endpoints_after_recovery": new_endpoints,
        "new_external_endpoints_after_recovery": new_external,
        "new_protocols_after_recovery": new_protocols,
        "new_ports_after_recovery": new_ports,
        "policy_candidates_before": policy_before,
        "policy_candidates_after": policy_after,
        "policy_candidates_added": policy_added,
        "policy_candidates_removed": policy_removed,
        "no_endpoint_expansion": not new_endpoints,
        "no_external_expansion": not new_external,
        "no_protocol_expansion": not new_protocols,
        "no_port_expansion": not new_ports,
        "no_policy_expansion": not policy_added,
    },
    "service_log": {
        "dns_records": len(dns_records),
        "https_records": len(service_records),
        "ntp_records": len(ntp_records),
    },
    "limitations": [
        "仅覆盖当前 DCS-960L FirmAE 影子设备，不代表物理设备或真实厂商云。",
        "WAN 中断通过隔离 tap 的独立 nft 表实现，服务端和 DNS 仍在隔离宿主运行。",
        "PASS 仅表示本次 pre/outage/post 窗口没有观察到端点、协议、端口或策略候选扩张；不证明长期稳定性或生产网络安全。",
        "TLS 服务状态和证书信任边界由本目录日志与 pcap 单独记录，不能把一次连接尝试解释为 HTTP 状态解析。",
    ],
    "cleanup": {
        "nft_table_removed": True,
        "qemu_exited": False,
        "kept_running": True,
    },
    "unclassified_device_packets": unclassified,
}
(root / "run.json").write_text(
    json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
    encoding="utf-8",
)
files = sorted(
    path for path in root.iterdir()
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
