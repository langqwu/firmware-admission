#!/usr/bin/env python3
"""On-demand host controller for K230 Physical Admission Demo (via /dev/ttyACM0).

Usage:
  python3 k230_ctl.py start   # Bring up eth 192.168.100.2 + Chinese LCD UI + camera simulator
  python3 k230_ctl.py stop    # Cleanly stop LCD UI (turns screen off) + simulator + RTSP
  python3 k230_ctl.py status  # Show running status on K230
"""

import glob
import os
import sys
import time

try:
    import serial
except ImportError:
    sys.stderr.write("请使用带 pyserial 的 Python 运行，例如: ~/zephyrproject/.venv/bin/python k230_ctl.py start\n")
    sys.exit(1)


def find_k230_uart() -> str:
    by_id = sorted(glob.glob("/dev/serial/by-id/usb-1a86_USB_Dual_Serial_*-if00"))
    if by_id:
        return os.path.realpath(by_id[0])
    if os.path.exists("/dev/ttyACM0"):
        return "/dev/ttyACM0"
    raise RuntimeError("未检测到 K230 调试串口（CH342 if00 / /dev/ttyACM0）")


def send_cmd(s: serial.Serial, cmd: str, wait: float = 1.0) -> str:
    s.write((cmd + "\r\n").encode())
    end = time.time() + wait
    buf = bytearray()
    while time.time() < end:
        c = s.read(16384)
        if c:
            buf.extend(c)
    return buf.decode("utf-8", errors="replace")


def ensure_logged_in(s: serial.Serial) -> None:
    out = send_cmd(s, "", 0.6)
    # If K230 got interrupted into U-Boot prompt (K230#), automatically boot Linux
    if "K230#" in out or "=>" in out:
        print("[K230] 检测到停留在 U-Boot 命令行，正在自动引导 Linux (约需 20 秒)...", flush=True)
        s.write(b"boot\r\n")
        end = time.time() + 35
        buf = ""
        while time.time() < end:
            c = s.read(16384)
            if c:
                buf += c.decode("utf-8", errors="replace")
                if "login:" in buf or "root@k230" in buf:
                    break
        out = buf[-512:]
    if "login:" in out:
        out = send_cmd(s, "root", 1.2)
        if "Password:" in out:
            send_cmd(s, "root", 1.8)
    elif "Password:" in out:
        send_cmd(s, "root", 1.8)


def main() -> None:
    if len(sys.argv) < 2 or sys.argv[1] not in ("start", "standby", "stop", "status"):
        print("用法: k230_ctl.py [start|standby|stop|status]")
        sys.exit(2)

    action = sys.argv[1]
    dev = find_k230_uart()
    s = serial.Serial(dev, 115200, timeout=0.4, write_timeout=2.0)
    try:
        ensure_logged_in(s)
        out = send_cmd(s, f"/root/admission_demo.sh {action}", 2.2)
        for line in out.splitlines():
            if line.strip() and not line.strip().startswith("root@k230"):
                print(line)
    finally:
        s.close()


if __name__ == "__main__":
    main()
