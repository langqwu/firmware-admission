#!/usr/bin/env bash
# S0 环境自检（在 WSL 里以 root 运行）
# 用法：sudo bash /mnt/e/dsh_talking/firmware-admission/materials/shadownet/env_check.sh
# 输出：materials/shadownet/env-check.txt（由 Agent 读取，不需要你复制粘贴）

set -u
OUT=/mnt/e/dsh_talking/firmware-admission/materials/shadownet/env-check.txt
REPO=/mnt/e/dsh_talking/firmware-admission

{
  echo "# S0 env check $(date -Is)"
  echo
  echo "## id"
  id
  echo
  echo "## kernel"
  uname -a
  echo
  echo "## os"
  head -3 /etc/os-release
  echo
  echo "## python"
  command -v python3 || echo "MISSING python3"
  python3 -V 2>&1 || true
  echo
  echo "## tools"
  for t in openssl nft tcpdump tshark dig curl dnsmasq iptables ip ss; do
    printf '%-10s %s\n' "$t" "$(command -v "$t" || echo MISSING)"
  done
  echo
  echo "## versions"
  nft --version 2>&1 | head -1
  tcpdump --version 2>&1 | head -1
  tshark -v 2>&1 | head -1
  openssl version 2>&1
  dnsmasq --version 2>&1 | head -1
  echo
  echo "## netns capability"
  if ip netns add adm-probe 2>/tmp/adm_ns_err; then
    echo "netns-add OK"
    ip netns del adm-probe
  else
    echo "netns-add FAIL: $(cat /tmp/adm_ns_err)"
  fi
  echo
  echo "## nft capability"
  if nft add table inet adm_probe 2>/tmp/adm_nft_err; then
    echo "nft-OK"
    nft delete table inet adm_probe
  else
    echo "nft-FAIL: $(cat /tmp/adm_nft_err)"
  fi
  echo
  echo "## wsl"
  grep -qi microsoft /proc/version && echo "running under WSL" || echo "not WSL"
  echo
  echo "## repo"
  cd "$REPO" || { echo "REPO MISSING: $REPO"; exit 0; }
  git log --oneline -1
  python3 -m pytest -q 2>&1 | tail -3
} > "$OUT" 2>&1

echo "written: $OUT"
