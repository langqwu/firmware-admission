"""K230/Zephyr 实物原型证据的计数、结构和完整性回归。"""

from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path

import pytest

from src.outcomes import load_outcomes

PROJECT_ROOT = Path(__file__).resolve().parents[1]
EVIDENCE = PROJECT_ROOT / "materials" / "k230-physical" / "k230_physical" / "evidence"
K230_ROOT = PROJECT_ROOT / "materials" / "k230-physical"


def _pcap_packets(path: Path) -> list[tuple[float, int, bytes]]:
    data = path.read_bytes()
    magic = data[:4]
    endian = "<" if magic in {b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"} else ">"
    supported = {
        b"\xd4\xc3\xb2\xa1",
        b"\xa1\xb2\xc3\xd4",
        b"\x4d\x3c\xb2\xa1",
        b"\xa1\xb2\x3c\x4d",
    }
    if magic not in supported:
        raise AssertionError(f"不是支持的 PCAP: {path.name}")
    _, _, _, _, _, _, linktype = struct.unpack(endian + "IHHIIII", data[:24])
    packets = []
    offset = 24
    while offset + 16 <= len(data):
        sec, usec, included, _ = struct.unpack(endian + "IIII", data[offset : offset + 16])
        offset += 16
        packets.append((sec + usec / 1_000_000, linktype, data[offset : offset + included]))
        offset += included
    return packets


def _ipv4(packet: tuple[float, int, bytes]) -> tuple[int, bytes] | None:
    _, linktype, frame = packet
    if linktype == 113 and len(frame) >= 16:
        return struct.unpack("!H", frame[14:16])[0], frame[16:]
    if linktype == 1 and len(frame) >= 14:
        ether_type = struct.unpack("!H", frame[12:14])[0]
        if ether_type in {0x0800, 0x86DD}:
            return ether_type, frame[14:]
    return None


def _tcp_counts(path: Path, port: int) -> tuple[int, int]:
    syn = syn_ack = 0
    for packet in _pcap_packets(path):
        parsed = _ipv4(packet)
        if parsed is None:
            continue
        ether_type, ip = parsed
        if ether_type != 0x0800 or len(ip) < 20:
            continue
        header_len = (ip[0] & 0x0F) * 4
        if ip[9] != 6 or len(ip) < header_len + 14:
            continue
        source_port, dest_port = struct.unpack("!HH", ip[header_len : header_len + 4])
        if port not in {source_port, dest_port}:
            continue
        flags = ip[header_len + 13]
        if flags & 0x02:
            if flags & 0x10:
                syn_ack += 1
            else:
                syn += 1
    return syn, syn_ack


def _assert_manifest(root: Path) -> None:
    for line in (root / "manifest.sha256").read_text(encoding="utf-8").splitlines():
        digest, name = line.split(maxsplit=1)
        actual = hashlib.sha256((root / name).read_bytes()).hexdigest()
        assert actual == digest, name


def test_k230_pcap_counts_and_structured_probe() -> None:
    phase1 = _pcap_packets(EVIDENCE / "k230_phase1_observe.pcap")
    phase2 = _pcap_packets(EVIDENCE / "k230_phase2_enforce.pcap")

    assert len(phase1) == 362
    duration = max(item[0] for item in phase1) - min(item[0] for item in phase1)
    assert duration == pytest.approx(16.139098, abs=1e-6)
    assert _tcp_counts(EVIDENCE / "k230_phase1_observe.pcap", 9090) == (9, 9)
    assert _tcp_counts(EVIDENCE / "k230_phase1_observe.pcap", 8443) == (9, 9)
    assert len(phase2) == 74
    assert _tcp_counts(EVIDENCE / "k230_phase2_enforce.pcap", 9090) == (6, 0)
    assert _tcp_counts(EVIDENCE / "k230_phase2_enforce.pcap", 8443) == (6, 0)

    probe = json.loads((EVIDENCE / "admin_probe.json").read_text(encoding="utf-8"))
    assert probe["check_code"] == "CRED_DEFAULT_ADMIN_WEB"
    assert probe["evidence_level"] == "E1"
    assert probe["status_code"] == 200
    assert probe["probe"]["auth"]["password"] == "<empty>"
    assert "curl" in probe["command"]
    raw_root = EVIDENCE.parent
    assert all(
        (EVIDENCE / ref).is_file() or (raw_root / ref).is_file()
        for ref in probe["raw_ref"]
    )
    assert probe["observed"]["authentication"] == "accepted"
    outcomes = load_outcomes(
        EVIDENCE / "outcomes.json",
        expected_codes={"CRED_DEFAULT_ADMIN_WEB"},
        require_complete=True,
        base_dir=PROJECT_ROOT,
    )
    assert outcomes.checks["CRED_DEFAULT_ADMIN_WEB"].status == "found"


def test_k230_and_zephyr_evidence_manifests_verify() -> None:
    _assert_manifest(EVIDENCE)
    _assert_manifest(PROJECT_ROOT / "materials" / "k230-physical" / "zephyr_qemu" / "evidence")


def test_k230_reproduction_entrypoints_do_not_depend_on_author_home() -> None:
    source_files = [
        path
        for path in K230_ROOT.rglob("*")
        if path.suffix in {".py", ".sh"} and "evidence" not in path.parts
    ]

    assert source_files
    offenders = [
        str(path.relative_to(PROJECT_ROOT))
        for path in source_files
        if "/home/szf" in path.read_text(encoding="utf-8")
    ]
    assert offenders == []
