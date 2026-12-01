#!/bin/bash
for i in $(seq 1 100); do
  if ping -c1 -W1 192.168.0.1 >/dev/null 2>&1; then
    echo "READY"
    ip -br addr show tap2_0
    exit 0
  fi
  sleep 3
done
echo "TIMEOUT"
ip -br addr show tap2_0 2>/dev/null || true
tail -40 /tmp/dcs_spike_run.log
exit 1
