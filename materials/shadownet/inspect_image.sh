#!/bin/bash
set -u
IMG=/home/rmua/t12/FirmAE/scratch/2/image.raw
fdisk -l "$IMG" | head -20
LOOP=$(losetup -Pr --show "$IMG")
echo "LOOP=$LOOP"
ls -l "${LOOP}"* 2>/dev/null || true
mkdir -p /tmp/dcs_img
if mount -o ro "${LOOP}p1" /tmp/dcs_img 2>/tmp/dcs_mount.err; then
  echo "--- resolv.conf ---"
  cat /tmp/dcs_img/etc/resolv.conf 2>/dev/null
  echo "--- hosts ---"
  cat /tmp/dcs_img/etc/hosts 2>/dev/null
  echo "--- ntp/dns config refs ---"
  grep -R "ntp\|nameserver" /tmp/dcs_img/etc 2>/dev/null | head -20
  umount /tmp/dcs_img
else
  cat /tmp/dcs_mount.err
fi
losetup -d "$LOOP" 2>/dev/null || true
