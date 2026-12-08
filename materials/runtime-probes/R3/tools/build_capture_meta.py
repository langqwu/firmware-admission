#!/usr/bin/env python3
"""Build capture metadata only when both bridge and pcap prove WAN observation."""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path


def _relative(path: Path, root: Path) -> str:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        raise ValueError(f"artifact must stay under project root: {path}") from None


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--bridge-summary", required=True)
    parser.add_argument("--pcap", required=True)
    parser.add_argument("--text", required=True)
    parser.add_argument("--interface", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--base-dir", required=True)
    args = parser.parse_args()

    root = Path(args.base_dir)
    bridge_path = Path(args.bridge_summary)
    pcap_path = Path(args.pcap)
    text_path = Path(args.text)
    bridge = json.loads(bridge_path.read_text(encoding="utf-8"))
    text = text_path.read_text(encoding="utf-8", errors="replace")
    packets = sum(1 for line in text.splitlines() if re.match(r"^\d{4}-", line))
    healthy = (
        bridge.get("connected") is True
        and bridge.get("observed_device_traffic") is True
        and int(bridge.get("frames_from_device", 0)) > 0
        and int(bridge.get("frames_to_device", 0)) > 0
        and pcap_path.is_file()
        and pcap_path.stat().st_size > 24
        and packets > 0
    )
    payload = {
        "schema": "firmware-admission.wan-capture/1",
        "interface": args.interface,
        "wan_attached": healthy,
        "capture_health": "ok" if healthy else "failed",
        "duration_s": float(bridge.get("duration_s", 0)),
        "packet_count": int(bridge.get("frames_from_device", 0))
        + int(bridge.get("frames_to_device", 0)),
        "frames_from_device": int(bridge.get("frames_from_device", 0)),
        "frames_to_device": int(bridge.get("frames_to_device", 0)),
        "device_mac_counts": bridge.get("device_mac_counts", {}),
        "tcpdump_packets": packets,
        "bridge_summary": _relative(bridge_path, root),
        "capture_artifact": _relative(pcap_path, root),
        "capture_text_artifact": _relative(text_path, root),
    }
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    if not healthy:
        raise SystemExit(f"WAN capture gate failed: {output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
