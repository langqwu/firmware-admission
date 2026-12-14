#!/usr/bin/env bash
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "请用 sudo 运行此脚本（需要创建隔离 netns、TAP 网卡和 nftables 规则）："
  echo "  sudo $0"
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BASE_DIR="${ZEPHYR_DEMO_BASE_DIR:-${SCRIPT_DIR}}"
RUN_DIR="${BASE_DIR}/run"
ELF="${ZEPHYR_ELF:-${BASE_DIR}/build/zephyr/zephyr.elf}"
QEMU="${ZEPHYR_QEMU:-$(command -v qemu-system-riscv64 || true)}"
NS="shadow_z"
TAP="ztap0"

if [[ -z "$QEMU" ]]; then
  echo "未找到 qemu-system-riscv64；请安装 QEMU 或用 ZEPHYR_QEMU 指定可执行文件。"
  exit 1
fi

if [[ ! -f "$ELF" ]]; then
  echo "未找到编译产物: $ELF"
  exit 1
fi

mkdir -p "$RUN_DIR"
rm -f "${RUN_DIR}"/*.pcap "${RUN_DIR}"/*.log

SRV_PID=""
TCPDUMP_PID=""

cleanup() {
  echo ""
  echo "=== [Phase 3] 一键撤回与环境归零 ==="
  [[ -n "$TCPDUMP_PID" ]] && kill "$TCPDUMP_PID" 2>/dev/null || true
  [[ -n "$SRV_PID" ]] && kill "$SRV_PID" 2>/dev/null || true
  if ip netns list | grep -qw "$NS"; then
    ip netns exec "$NS" nft delete table inet shadow_policy 2>/dev/null || true
    ip netns del "$NS" 2>/dev/null || true
  fi
  echo "残留检查:"
  echo "  netns '$NS': $(ip netns list | grep -cw "$NS" || true) 个"
  echo "  网卡 '$TAP': $(ip link show "$TAP" 2>/dev/null | wc -l) 个"
  echo "=== 环境已归零，运行产物保存在: $RUN_DIR ==="
}
trap cleanup EXIT

run_zephyr_qemu() {
  local log_file="$1"
  local pcap_file="$2"
  local pid_file="${RUN_DIR}/qemu.pid"

  rm -f "$log_file" "$pcap_file" "$pid_file"

  # 在隔离 netns 中启动 qemu_riscv64（用 QEMU 内置 filter-dump 直接落盘 pcap，避免 tcpdump AppArmor 限制）
  ip netns exec "$NS" "$QEMU" \
    -machine virt -bios none -m 256 \
    -cpu rv64i,i=on,m=on,a=on,f=on,d=on,c=on,zicsr=on,zifencei=on,zicntr=on,zkr=on,pmp=on,u=on \
    -global virtio-mmio.force-legacy=false \
    -display none -monitor none -no-reboot \
    -serial "file:${log_file}" -pidfile "$pid_file" \
    -netdev tap,id=n1,script=no,downscript=no,ifname="$TAP" \
    -object "filter-dump,id=pcap0,netdev=n1,file=${pcap_file}" \
    -device virtio-net-device,netdev=n1,bus=virtio-mmio-bus.0 \
    -kernel "$ELF" </dev/null >/dev/null 2>&1 &
  local q_wrap_pid=$!

  # 轮询等待固件打印 SHADOW_DEMO_DONE（最多 15 秒）
  for _ in $(seq 1 75); do
    if [[ -f "$log_file" ]] && grep -q "SHADOW_DEMO_DONE" "$log_file"; then
      break
    fi
    sleep 0.2
  done

  if [[ -f "$pid_file" ]]; then
    kill -TERM "$(cat "$pid_file")" 2>/dev/null || true
    sleep 0.2
    kill -9 "$(cat "$pid_file")" 2>/dev/null || true
  fi
  kill -9 "$q_wrap_pid" 2>/dev/null || true
  wait "$q_wrap_pid" 2>/dev/null || true

  cat "$log_file"
}

echo "=== [Init] 创建隔离影子网络 ($NS / $TAP, 断外网) ==="
ip netns del "$NS" 2>/dev/null || true
ip netns add "$NS"
ip netns exec "$NS" ip link set lo up
ip netns exec "$NS" ip tuntap add dev "$TAP" mode tap
ip netns exec "$NS" ip link set "$TAP" up
ip netns exec "$NS" ip addr add 192.0.2.2/24 dev "$TAP"
ip netns exec "$NS" ip addr add 192.0.2.10/24 dev "$TAP"
ip netns exec "$NS" ip addr add 192.0.2.20/24 dev "$TAP"

echo "=== [Init] 在隔离网段内启动假 DNS(53) 与假 HTTP(8080/9090) ==="
ip netns exec "$NS" python3 "${BASE_DIR}/fake_services.py" > "${RUN_DIR}/fake_services.log" 2>&1 &
SRV_PID=$!
sleep 0.8

echo ""
echo "================================================================"
echo "=== [Phase 1] 观察取证（无策略拦截，捕获 Zephyr 全部真实外联） ==="
echo "================================================================"
run_zephyr_qemu "${RUN_DIR}/phase1_console.log" "${RUN_DIR}/phase1_observe.pcap"

echo ""
echo "--- Phase 1 抓包摘要 (tcpdump -nn -r -) ---"
(tcpdump -nn -r - < "${RUN_DIR}/phase1_observe.pcap" 2>/dev/null || true) | head -n 30

echo ""
echo "================================================================"
echo "=== [Phase 2] 下发最小权限 nftables 策略并回放校验 ==="
echo "=== 仅放行: DNS(192.0.2.2:53) + ALLOWED_API(192.0.2.10:8080) ==="
echo "=== 预期:   ALLOWED_API=PASS (0误杀), UNREG_TELEMETRY=BLOCKED ==="
echo "================================================================"
ip netns exec "$NS" nft -f - <<'EOF'
table inet shadow_policy {
    chain input {
        type filter hook input priority 0; policy drop;
        iifname "lo" accept
        ct state established,related accept
        iifname "ztap0" ip daddr 192.0.2.2 udp dport 53 counter accept comment "allow-shadow-dns"
        iifname "ztap0" ip daddr 192.0.2.10 tcp dport 8080 counter accept comment "allow-verified-api"
        iifname "ztap0" counter drop comment "drop-unregistered-egress"
    }
}
EOF

run_zephyr_qemu "${RUN_DIR}/phase2_console.log" "${RUN_DIR}/phase2_enforce.pcap"

echo ""
echo "--- Phase 2 nftables 真实命中计数 ---"
ip netns exec "$NS" nft list table inet shadow_policy

echo ""
echo "--- 假服务日志 (fake_services.log) ---"
cat "${RUN_DIR}/fake_services.log"
