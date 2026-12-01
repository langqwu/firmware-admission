#!/bin/bash
set -u
ROOT=$(find /root/fw -maxdepth 6 -type d -name squashfs-root 2>/dev/null | head -1)
echo "ROOT=$ROOT"
if [ -n "$ROOT" ]; then
  echo "--- resolv.conf ---"
  cat "$ROOT/etc/resolv.conf" 2>/dev/null || echo missing
  echo "--- hosts ---"
  cat "$ROOT/etc/hosts" 2>/dev/null || echo missing
  echo "--- ntp refs ---"
  grep -R "ntp1.dlink.com\|NTP" "$ROOT/etc" "$ROOT/www" 2>/dev/null | head -20
fi
