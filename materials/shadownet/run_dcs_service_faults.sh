#!/usr/bin/env bash
# DCS-960L 受控云端服务异常窗口。
# 仅针对当前 FirmAE 影子设备，不代表物理设备或真实厂商云。
set -u

REPO=/mnt/e/dsh_talking/firmware-admission
TAP=${FIRMAE_TAP:-tap2_0}
DCS_HOST=${DCS_READY_HOST:-192.168.0.20}
KEEP_RUNNING=${KEEP_RUNNING:-0}
STATUS=${STATUS:-503}
FAULT_KIND=${FAULT_KIND:-status}
SERVICE_CERT=${SERVICE_CERT:-}
SERVICE_KEY=${SERVICE_KEY:-}
CA_CERT=${CA_CERT:-}
TRUST_MODE=${TRUST_MODE:-stock-firmware}
RUN_ID=${RUN_ID:-dcs-p1-service-${FAULT_KIND}-${STATUS}-$(date +%Y%m%d-%H%M%S)}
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
cleanup() {
  kill "$capture_pid" "$dns_pid" "$https_pid" 2>/dev/null || true
  wait "$capture_pid" 2>/dev/null || true
  wait "$dns_pid" 2>/dev/null || true
  wait "$https_pid" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

: > "$OUT/execution.log"
log "started_at=$(date -Is)"
log "device_host=$DCS_HOST"
log "fault_kind=$FAULT_KIND"
log "fault_http_status=$STATUS"

if [[ "$KEEP_RUNNING" != "1" ]]; then
  log "qemu_not_started_by_this_script"
  exit 2
fi
if [[ "$(http_code "$DCS_HOST")" == "000" ]]; then
  log "device_not_reachable"
  exit 1
fi

DCS_HOST="$DCS_HOST" DCS_NEW_IP="$DCS_HOST" \
  bash materials/shadownet/dcs_set_dns.sh >> "$OUT/set-dns.log" 2>&1 || true
if ! grep -q "TOKEN_LEN=32" "$OUT/set-dns.log"; then
  log "dns_configuration_failed"
  exit 1
fi

if [[ -n "$SERVICE_CERT" && -n "$SERVICE_KEY" ]]; then
  cp "$SERVICE_CERT" "$OUT/server.crt"
  cert_file=$OUT/server.crt
  key_file=$SERVICE_KEY
else
  python3 -m src.shadownet.services cert \
    --out-dir "$OUT/certs" \
    --hosts signal.auto.mydlink.com \
    > "$OUT/cert.stdout" 2> "$OUT/cert.stderr"
  cert_file=$OUT/certs/cert.pem
  key_file=$OUT/certs/key.pem
fi
if [[ -n "$CA_CERT" ]]; then
  cp "$CA_CERT" "$OUT/ca.crt"
fi

tcpdump -i "$TAP" -U -s 0 -w "$OUT/service.pcap" \
  "host $DCS_HOST and (tcp port 80 or tcp port 443 or udp port 53 or udp port 123)" \
  > "$OUT/tcpdump.stderr" 2>&1 &
capture_pid=$!
python3 -m src.shadownet.services dns-fault \
  --bind 192.168.0.2 --port 53 --log "$OUT/dns.log" \
  --rule signal.auto.mydlink.com=a:192.168.0.2 \
  > "$OUT/dns.stdout" 2> "$OUT/dns.stderr" &
dns_pid=$!
if [[ "$FAULT_KIND" == "status" ]]; then
  python3 -m src.shadownet.services https \
    --bind 192.168.0.2 --port 443 --status "$STATUS" \
    --cert "$cert_file" --key "$key_file" \
    --log "$OUT/service.log" \
    > "$OUT/service.stdout" 2> "$OUT/service.stderr" &
else
  python3 -m src.shadownet.services service-fault \
    --bind 192.168.0.2 --port 443 --mode "$FAULT_KIND" \
    --log "$OUT/service.log" \
    > "$OUT/service.stdout" 2> "$OUT/service.stderr" &
fi
https_pid=$!
sleep 2

DCS_HOST="$DCS_HOST" NTP_SERVER=ntp1.dlink.com \
  bash materials/shadownet/dcs_set_ntp.sh >> "$OUT/trigger.log" 2>&1 || true
sleep 35
log "finished_at=$(date -Is)"

cleanup
trap - EXIT INT TERM
tcpdump -nn -tttt -r "$OUT/service.pcap" > "$OUT/tcpdump.txt" 2>/dev/null || true

python3 - "$OUT" "$STATUS" "$DCS_HOST" "$FAULT_KIND" "$TRUST_MODE" <<'PY'
import hashlib
import json
from pathlib import Path
import re
import sys

root = Path(sys.argv[1])
status = sys.argv[2]
device_ip = sys.argv[3]
fault_kind = sys.argv[4]
trust_mode = sys.argv[5]
text = (root / "tcpdump.txt").read_text(encoding="utf-8", errors="replace")
flows = re.findall(
    rf"IP {re.escape(device_ip)}\.\d+ > ([^:]+)\.(80|443|53|123):",
    text,
)
service_records = []
service_log = root / "service.log"
if service_log.exists():
    service_records = [
        json.loads(line)
        for line in service_log.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
request_records = [
    item for item in service_records
    if item.get("event") == "request" and item.get("peer") == device_ip
]
invalid_http_records = [
    item for item in service_records
    if item.get("event") == "invalid-http-request"
    and item.get("peer") == device_ip
]
private_protocol_frames = [
    item for item in invalid_http_records
    if str(item.get("raw_hex", "")).startswith("babefefa")
]
device_connections = [
    (target, port) for target, port in flows
    if target == "192.168.0.2" and port == "443"
]
fallback_http = [
    target for target, port in flows if port == "80"
]
device_443_payloads = len(re.findall(
    rf"IP {re.escape(device_ip)}\.\d+ > 192\.168\.0\.2\.443: Flags \[P\.\].* length [1-9]",
    text,
))
device_443_syns = len(re.findall(
    rf"IP {re.escape(device_ip)}\.\d+ > 192\.168\.0\.2\.443: Flags \[S\],",
    text,
))
server_443_payloads = len(re.findall(
    r"IP 192\.168\.0\.2\.443 > .*: Flags \[P\.\].* length [1-9]",
    text,
))
device_443_7_byte_payloads = len(re.findall(
    rf"IP {re.escape(device_ip)}\.\d+ > 192\.168\.0\.2\.443: Flags \[P\.\].* length 7",
    text,
))
if request_records:
    observation = "http-request-observed"
elif fault_kind == "status" and device_443_7_byte_payloads:
    observation = "tls-certificate-rejected-before-http"
elif private_protocol_frames:
    observation = "private-tls-application-frame-observed-no-http"
elif device_443_payloads:
    observation = "tls-handshake-or-payload-observed-no-http"
elif device_connections:
    observation = "tls-or-service-connection-observed"
else:
    observation = "no-device-flow"
payload = {
    "schema": "firmware-admission.dcs-service-fault-window/1",
    "status": (
        "PASS"
        if (request_records if fault_kind == "status" else device_connections)
        else "PARTIAL"
        if device_connections
        else "NO_DEVICE_FLOW"
    ),
    "evidence_class": "FirmAE-device-source" if device_connections else "control-plane-only",
    "device_evidence": bool(device_connections),
    "fault_kind": fault_kind,
    "requested_http_status": int(status) if fault_kind == "status" else None,
    "observation": observation,
    "trust_mode": trust_mode,
    "trust_anchor": {
        "ca_cert": "ca.crt" if (root / "ca.crt").is_file() else None,
        "server_cert": "server.crt" if (root / "server.crt").is_file() else None,
    },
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
        "controlled_https": "192.168.0.2:443/tcp",
    },
    "observed": {
        "device_443_packets": len(device_connections),
        "device_443_syns": device_443_syns,
        "service_requests": len(request_records),
        "http_request_observed": bool(request_records),
        "http_status_sent": bool(request_records) and fault_kind == "status",
        "device_443_payload_packets": device_443_payloads,
        "server_443_payload_packets": server_443_payloads,
        "device_443_7_byte_payloads": device_443_7_byte_payloads,
        "invalid_http_requests": len(invalid_http_records),
        "private_application_frame_count": len(private_protocol_frames),
        "private_application_frame_length": (
            private_protocol_frames[0].get("raw_length")
            if private_protocol_frames
            else None
        ),
        "private_application_frame_hex": (
            private_protocol_frames[0].get("raw_hex")
            if private_protocol_frames
            else None
        ),
        "service_request_peers": sorted({
            item.get("peer", "") for item in request_records if item.get("peer")
        }),
        "fallback_http_targets": sorted(set(fallback_http)),
        "device_direct_targets": sorted(set(f"{host}:{port}" for host, port in flows)),
    },
    "limitations": [
        "仅覆盖当前 DCS-960L FirmAE 窗口，不代表物理设备。",
        (
            "本次未安装受控 CA；设备拒绝证书时，443 TCP 尝试仍可观测，"
            "但不能证明设备解析了 HTTP 状态码。"
            if trust_mode == "stock-firmware"
            else (
                f"受控 CA 已通过 {trust_mode} 安装到 FirmAE 根文件系统；"
                "该替换只用于受控实验，不代表厂商真实信任链。"
            )
        ),
        (
            "没有服务端 event=request 时，TLS 连接、握手或加密应用数据"
            "都不能解释为设备解析了 HTTP 状态码。"
        ),
        (
            "检测到私有 TLS 应用帧时，帧内容和业务语义仍需单独还原；"
            "不能把二进制帧误写为 HTTP 4xx/5xx 处理。"
        ),
    ],
    "cleanup": {"qemu_exited": False, "kept_running": True},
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
