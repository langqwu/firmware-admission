#!/usr/bin/env python3
"""Bridge one QEMU socket netdev to a Linux tap and record frame directions."""

from __future__ import annotations

import argparse
import fcntl
import json
import os
import select
import signal
import socket
import struct
import time
from collections import Counter
from pathlib import Path
from typing import BinaryIO

IFF_TAP = 0x0002
IFF_NO_PI = 0x1000
TUNSETIFF = 0x400454CA
STOP = False


def _stop(_signum: int, _frame: object) -> None:
    global STOP
    STOP = True


def _recv_exact(sock: socket.socket, size: int) -> bytes | None:
    chunks: list[bytes] = []
    remaining = size
    while remaining:
        chunk = sock.recv(remaining)
        if not chunk:
            return None
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _open_tap(name: str) -> BinaryIO:
    fd = os.open("/dev/net/tun", os.O_RDWR | os.O_NONBLOCK)
    request = struct.pack("16sH", name.encode("ascii"), IFF_TAP | IFF_NO_PI)
    try:
        fcntl.ioctl(fd, TUNSETIFF, request)
    except OSError:
        os.close(fd)
        raise
    return os.fdopen(fd, "r+b", buffering=0)


def _mac(frame: bytes) -> str:
    return ":".join(f"{byte:02x}" for byte in frame[6:12]) if len(frame) >= 12 else "unknown"


def _write_summary(path: Path, payload: dict[str, object]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    temporary.replace(path)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--tap", required=True)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--summary", required=True)
    parser.add_argument("--connect-timeout", type=float, default=30.0)
    args = parser.parse_args()

    signal.signal(signal.SIGINT, _stop)
    signal.signal(signal.SIGTERM, _stop)
    summary_path = Path(args.summary)
    started = time.monotonic()
    source_macs: Counter[str] = Counter()
    from_device = 0
    to_device = 0
    connected = False
    error = ""

    try:
        deadline = started + args.connect_timeout
        qemu = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        while time.monotonic() < deadline and not STOP:
            try:
                qemu.connect(("127.0.0.1", args.port))
                connected = True
                break
            except OSError:
                time.sleep(0.2)
        if not connected:
            raise TimeoutError(f"QEMU socket did not accept on port {args.port}")

        tap = _open_tap(args.tap)
        qemu.settimeout(0.2)
        while not STOP:
            readable, _, _ = select.select([qemu, tap], [], [], 0.5)
            if qemu in readable:
                header = _recv_exact(qemu, 4)
                if header is None:
                    break
                size = struct.unpack("!I", header)[0]
                frame = _recv_exact(qemu, size)
                if frame is None:
                    break
                from_device += 1
                source_macs[_mac(frame)] += 1
                os.write(tap.fileno(), frame)
            if tap in readable:
                try:
                    frame = os.read(tap.fileno(), 65535)
                except BlockingIOError:
                    continue
                if frame:
                    to_device += 1
                    qemu.sendall(struct.pack("!I", len(frame)) + frame)
    except (OSError, TimeoutError) as exc:
        error = str(exc)
    finally:
        duration = time.monotonic() - started
        _write_summary(
            summary_path,
            {
                "schema": "firmware-admission.qemu-wan-bridge/1",
                "tap": args.tap,
                "qemu_socket_port": args.port,
                "connected": connected,
                "duration_s": round(duration, 3),
                "frames_from_device": from_device,
                "frames_to_device": to_device,
                "device_mac_counts": dict(sorted(source_macs.items())),
                "observed_device_traffic": from_device > 0,
                "error": error,
            },
        )
    return 0 if connected and from_device > 0 and not error else 2


if __name__ == "__main__":
    raise SystemExit(main())
