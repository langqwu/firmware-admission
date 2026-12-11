"""P1 受控故障注入底座。

本模块验证 DNS 异常、rebinding、NTP 偏移/超时、WAN down/up，以及
HTTP 4xx/5xx、TLS 证书失败、连接重置、畸形响应和服务不可达控制能力。
控制面自测不等于设备行为结论；只有把同一能力接到 FirmAE/物理设备并生成
flows/evidence 后，才能写成设备级 P1 结果。
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import socket
import struct
import sys
import tempfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from src.shadownet.model import PlannedCommand
from src.shadownet.planner import LogicalPlan
from src.shadownet.services import (
    NTP_EPOCH_OFFSET,
    JsonlLog,
    build_router_advertisement,
    dhcpv4_server_loop,
    dhcpv6_server_loop,
    dns_fault_server_loop,
    generate_cert,
    ntp_fault_server_loop,
    parse_dns_answer,
    parse_dns_fault_rule,
    parse_router_advertisement,
    probe_dhcpv4,
    probe_dhcpv6,
    probe_dns,
    probe_mqtt,
    probe_onvif,
    probe_rtsp,
    probe_service_fault,
    serve_dns_fault,
    serve_dhcpv4,
    serve_dhcpv6,
    serve_http,
    serve_https,
    serve_mqtt,
    serve_ntp,
    serve_onvif,
    serve_rtsp,
    serve_service_fault,
)

__all__ = [
    "build_wan_recovery_commands",
    "main",
    "run_control_plane_smoke",
    "run_eastwest_control_plane_smoke",
    "run_onboarding_control_plane_smoke",
    "run_service_control_plane_smoke",
    "verify_control_plane_smoke",
    "verify_eastwest_control_plane_smoke",
    "verify_onboarding_control_plane_smoke",
    "verify_service_control_plane_smoke",
]

_SCHEMA = "firmware-admission.p1-fault-control-smoke/1"
_SERVICE_SCHEMA = "firmware-admission.p1-service-fault-control-smoke/1"
_EASTWEST_SCHEMA = "firmware-admission.p1-eastwest-control-smoke/1"
_ONBOARDING_SCHEMA = "firmware-admission.p1-onboarding-control-smoke/1"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def _dump(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
        newline="\n",
    )


def _write_events(path: Path, rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        "".join(
            json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n"
            for row in rows
        ),
        encoding="utf-8",
        newline="\n",
    )


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verify_control_plane_smoke(out_dir: str | Path) -> bool:
    root = Path(out_dir)
    manifest = root / "manifest.sha256"
    if not manifest.is_file():
        return False
    rows: dict[str, str] = {}
    for line in manifest.read_text(encoding="utf-8").splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  ([A-Za-z0-9._-]+)", line)
        if match is None or match.group(2) in rows:
            return False
        rows[match.group(2)] = match.group(1)
    expected = {
        "dns-fault.log",
        "ntp-fault.log",
        "events.jsonl",
        "summary.json",
        "summary.md",
    }
    if set(rows) != expected:
        return False
    if any(
        not (root / name).is_file() or _sha256(root / name) != digest
        for name, digest in rows.items()
    ):
        return False
    try:
        summary = json.loads(
            (root / "summary.json").read_text(encoding="utf-8")
        )
    except (OSError, ValueError):
        return False
    return (
        summary.get("schema") == _SCHEMA
        and summary.get("status") in {"PASS", "FAIL"}
        and summary.get("device_evidence") is False
        and summary.get("evidence_class") == "control-plane-self-test"
    )


def verify_service_control_plane_smoke(out_dir: str | Path) -> bool:
    root = Path(out_dir)
    manifest = root / "manifest.sha256"
    if not manifest.is_file():
        return False
    rows: dict[str, str] = {}
    for line in manifest.read_text(encoding="utf-8").splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  ([A-Za-z0-9._-]+)", line)
        if match is None or match.group(2) in rows:
            return False
        rows[match.group(2)] = match.group(1)
    expected = {
        "events.jsonl",
        "service-fault.log",
        "summary.json",
        "summary.md",
    }
    if set(rows) != expected:
        return False
    if any(
        not (root / name).is_file() or _sha256(root / name) != digest
        for name, digest in rows.items()
    ):
        return False
    try:
        summary = json.loads(
            (root / "summary.json").read_text(encoding="utf-8")
        )
    except (OSError, ValueError):
        return False
    return (
        summary.get("schema") == _SERVICE_SCHEMA
        and summary.get("status") in {"PASS", "FAIL"}
        and summary.get("device_evidence") is False
        and summary.get("evidence_class") == "control-plane-self-test"
    )


def verify_eastwest_control_plane_smoke(out_dir: str | Path) -> bool:
    root = Path(out_dir)
    manifest = root / "manifest.sha256"
    if not manifest.is_file():
        return False
    rows: dict[str, str] = {}
    for line in manifest.read_text(encoding="utf-8").splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  ([A-Za-z0-9._-]+)", line)
        if match is None or match.group(2) in rows:
            return False
        rows[match.group(2)] = match.group(1)
    expected = {
        "eastwest.log",
        "events.jsonl",
        "summary.json",
        "summary.md",
    }
    if set(rows) != expected:
        return False
    if any(
        not (root / name).is_file() or _sha256(root / name) != digest
        for name, digest in rows.items()
    ):
        return False
    try:
        summary = json.loads(
            (root / "summary.json").read_text(encoding="utf-8")
        )
    except (OSError, ValueError):
        return False
    return (
        summary.get("schema") == _EASTWEST_SCHEMA
        and summary.get("status") in {"PASS", "FAIL"}
        and summary.get("device_evidence") is False
        and summary.get("evidence_class") == "control-plane-self-test"
    )


def verify_onboarding_control_plane_smoke(out_dir: str | Path) -> bool:
    root = Path(out_dir)
    manifest = root / "manifest.sha256"
    if not manifest.is_file():
        return False
    rows: dict[str, str] = {}
    for line in manifest.read_text(encoding="utf-8").splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  ([A-Za-z0-9._-]+)", line)
        if match is None or match.group(2) in rows:
            return False
        rows[match.group(2)] = match.group(1)
    expected = {
        "dhcpv4.log",
        "dhcpv6.log",
        "events.jsonl",
        "summary.json",
        "summary.md",
    }
    if set(rows) != expected:
        return False
    if any(
        not (root / name).is_file() or _sha256(root / name) != digest
        for name, digest in rows.items()
    ):
        return False
    try:
        summary = json.loads(
            (root / "summary.json").read_text(encoding="utf-8")
        )
    except (OSError, ValueError):
        return False
    return (
        summary.get("schema") == _ONBOARDING_SCHEMA
        and summary.get("status") in {"PASS", "FAIL"}
        and summary.get("device_evidence") is False
        and summary.get("evidence_class") == "control-plane-self-test"
    )


def _start_dns_server(
    out_dir: Path,
) -> tuple[socket.socket, threading.Event, dict[str, Any]]:
    rules = {
        rule.name: rule
        for rule in (
            parse_dns_fault_rule("normal.shadownet=a:127.0.0.2"),
            parse_dns_fault_rule("nxdomain.shadownet=nxdomain"),
            parse_dns_fault_rule("timeout.shadownet=drop"),
            parse_dns_fault_rule("wrong-a.shadownet=wrong_a:203.0.113.250"),
            parse_dns_fault_rule(
                "rebind.shadownet=rebind:127.0.0.2,127.0.0.3"
            ),
        )
    }
    log = out_dir / "dns-fault.log"
    sock = serve_dns_fault("127.0.0.1", 0, rules, log)
    stop = threading.Event()
    thread = threading.Thread(
        target=dns_fault_server_loop,
        args=(sock, rules, log, stop),
        daemon=True,
    )
    thread.start()
    return sock, stop, {
        "port": sock.getsockname()[1],
        "log": log,
        "rules": rules,
    }


def _dns_case(
    *,
    case_id: str,
    server: str,
    port: int,
    name: str,
    expected: dict[str, Any],
    timeout_s: float,
) -> dict[str, Any]:
    observed: dict[str, Any]
    try:
        observed = probe_dns(server, name, port=port, timeout=timeout_s)
        status = "pass" if all(
            observed.get(key) == value for key, value in expected.items()
        ) else "fail"
    except socket.timeout:
        observed = {"timeout": True}
        status = "pass" if expected == {"timeout": True} else "fail"
    except OSError as exc:
        observed = {"error": str(exc)}
        status = "fail"
    return {
        "ts": _now(),
        "event": "p1.fault.control",
        "id": case_id,
        "kind": "dns",
        "query": name,
        "expected": expected,
        "observed": observed,
        "status": status,
        "raw_ref": "dns-fault.log",
    }


def _ntp_request() -> bytes:
    request = bytearray(48)
    request[0] = 0x23
    now = time.time()
    request[40:48] = struct.pack("!II", int(now) + NTP_EPOCH_OFFSET, 0)
    return bytes(request)


def _ntp_case(
    *,
    case_id: str,
    mode: str,
    offset_s: float,
    timeout_s: float,
    out_dir: Path,
) -> dict[str, Any]:
    log = out_dir / "ntp-fault.log"
    sock = serve_ntp("127.0.0.1", 0, log)
    stop = threading.Event()
    thread = threading.Thread(
        target=ntp_fault_server_loop,
        args=(sock, JsonlLog(log), stop),
        kwargs={"mode": mode, "offset_s": offset_s},
        daemon=True,
    )
    thread.start()
    port = sock.getsockname()[1]
    started = time.time()
    observed: dict[str, Any]
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.settimeout(timeout_s)
            request = _ntp_request()
            client.sendto(request, ("127.0.0.1", port))
            response, _peer = client.recvfrom(1024)
        if len(response) < 48 or (response[0] & 0x07) != 4:
            observed = {"invalid_response": True}
            status = "fail"
        else:
            seconds = struct.unpack("!I", response[40:44])[0]
            observed_offset = seconds - NTP_EPOCH_OFFSET - started
            expected_offset = offset_s if mode == "offset" else 0.0
            observed = {
                "offset_s": round(observed_offset, 3),
                "expected_offset_s": expected_offset,
                "originate_matches": response[24:32] == request[40:48],
            }
            status = (
                "pass"
                if observed["originate_matches"]
                and abs(observed_offset - expected_offset) <= 2.0
                else "fail"
            )
    except socket.timeout:
        observed = {"timeout": True}
        status = "pass" if mode == "timeout" else "fail"
    finally:
        stop.set()
        sock.close()
        thread.join(timeout=2)
    return {
        "ts": _now(),
        "event": "p1.fault.control",
        "id": case_id,
        "kind": "ntp",
        "mode": mode,
        "expected": {
            "timeout": mode == "timeout",
            "offset_s": offset_s if mode == "offset" else 0.0,
        },
        "observed": observed,
        "status": status,
        "raw_ref": "ntp-fault.log",
    }


def run_control_plane_smoke(
    out_dir: str | Path, *, timeout_s: float = 0.4
) -> dict[str, Any]:
    """跑真实 UDP 故障注入自测；输出明确不具设备证据资格。"""

    if timeout_s <= 0:
        raise ValueError("timeout_s 必须 > 0")
    root = Path(out_dir)
    root.mkdir(parents=True, exist_ok=True)
    dns_sock, dns_stop, dns = _start_dns_server(root)
    cases: list[dict[str, Any]] = []
    try:
        port = dns["port"]
        cases.extend(
            [
                _dns_case(
                    case_id="dns-normal-a",
                    server="127.0.0.1",
                    port=port,
                    name="normal.shadownet",
                    expected={"rcode": 0, "address": "127.0.0.2"},
                    timeout_s=timeout_s,
                ),
                _dns_case(
                    case_id="dns-nxdomain",
                    server="127.0.0.1",
                    port=port,
                    name="nxdomain.shadownet",
                    expected={"rcode": 3, "answers": 0},
                    timeout_s=timeout_s,
                ),
                _dns_case(
                    case_id="dns-timeout",
                    server="127.0.0.1",
                    port=port,
                    name="timeout.shadownet",
                    expected={"timeout": True},
                    timeout_s=timeout_s,
                ),
                _dns_case(
                    case_id="dns-wrong-a",
                    server="127.0.0.1",
                    port=port,
                    name="wrong-a.shadownet",
                    expected={"rcode": 0, "address": "203.0.113.250"},
                    timeout_s=timeout_s,
                ),
                _dns_case(
                    case_id="dns-rebind-first",
                    server="127.0.0.1",
                    port=port,
                    name="rebind.shadownet",
                    expected={"rcode": 0, "address": "127.0.0.2"},
                    timeout_s=timeout_s,
                ),
                _dns_case(
                    case_id="dns-rebind-second",
                    server="127.0.0.1",
                    port=port,
                    name="rebind.shadownet",
                    expected={"rcode": 0, "address": "127.0.0.3"},
                    timeout_s=timeout_s,
                ),
            ]
        )
    finally:
        dns_stop.set()
        dns_sock.close()

    cases.extend(
        [
            _ntp_case(
                case_id="ntp-sync",
                mode="sync",
                offset_s=0.0,
                timeout_s=1.0,
                out_dir=root,
            ),
            _ntp_case(
                case_id="ntp-clock-forward",
                mode="offset",
                offset_s=31_536_000.0,
                timeout_s=1.0,
                out_dir=root,
            ),
            _ntp_case(
                case_id="ntp-timeout",
                mode="timeout",
                offset_s=0.0,
                timeout_s=0.4,
                out_dir=root,
            ),
        ]
    )
    passed = all(case["status"] == "pass" for case in cases)
    events = root / "events.jsonl"
    _write_events(events, cases)
    payload = {
        "schema": _SCHEMA,
        "generated_at": _now(),
        "status": "PASS" if passed else "FAIL",
        "evidence_class": "control-plane-self-test",
        "device_evidence": False,
        "cases": cases,
        "summary": {
            "total": len(cases),
            "pass": sum(case["status"] == "pass" for case in cases),
            "fail": sum(case["status"] == "fail" for case in cases),
        },
        "limitations": [
            "本自测只证明故障注入和观测底座可工作，不证明任何固件行为。",
            "设备级结论必须在 FirmAE/物理设备上生成 flows/evidence。",
            "WAN down/up 只生成命令计划，本次 smoke 未修改真实网络接口。",
        ],
    }
    summary_path = root / "summary.json"
    _dump(summary_path, payload)
    lines = [
        "# P1-02 故障注入控制面自测",
        "",
        f"- 状态：**{payload['status']}**",
        f"- 通过：{payload['summary']['pass']}/{payload['summary']['total']}",
        "- 证据等级：控制面自测，**不具设备 E1/E2 资格**",
        "- WAN down/up：仅验证命令计划生成，未执行 link down",
        "",
        "| 用例 | 结果 |",
        "|---|---|",
        *[f"| `{case['id']}` | {case['status'].upper()} |" for case in cases],
    ]
    markdown = root / "summary.md"
    markdown.write_text(
        "\n".join(lines) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    manifest_files = [
        "dns-fault.log",
        "ntp-fault.log",
        "events.jsonl",
        "summary.json",
        "summary.md",
    ]
    (root / "manifest.sha256").write_text(
        "".join(
            f"{_sha256(root / name)}  {name}\n"
            for name in manifest_files
            if (root / name).is_file()
        ),
        encoding="utf-8",
        newline="\n",
    )
    return payload


def _dhcpv4_case(
    *,
    case_id: str,
    dns: str | None,
    lease_s: int,
    log: Path,
) -> dict[str, Any]:
    sock = serve_dhcpv4("127.0.0.1", 0, log)
    stop = threading.Event()
    thread = threading.Thread(
        target=dhcpv4_server_loop,
        args=(sock,),
        kwargs={
            "server_ip": "192.168.0.2",
            "offered_ip": "192.168.0.1",
            "router": "192.168.0.2",
            "lease_s": lease_s,
            "dns": dns,
            "log_path": log,
            "stop": stop,
        },
        daemon=True,
    )
    thread.start()
    try:
        observed = probe_dhcpv4(
            "127.0.0.1",
            sock.getsockname()[1],
            timeout=2,
        )
    finally:
        stop.set()
        sock.close()
        thread.join(timeout=2)
    return {
        "ts": _now(),
        "event": "p1.onboarding.control",
        "id": case_id,
        "kind": "dhcpv4",
        "observed": observed,
        "status": "pass" if observed.get("ok") is True else "fail",
        "raw_ref": "dhcpv4.log",
    }


def _dhcpv6_case(
    *,
    case_id: str,
    dns: str | None,
    log: Path,
) -> dict[str, Any]:
    try:
        sock = serve_dhcpv6("::1", 0, log)
    except OSError as exc:
        return {
            "ts": _now(),
            "event": "p1.onboarding.control",
            "id": case_id,
            "kind": "dhcpv6",
            "observed": {"ok": False, "error": str(exc)},
            "status": "fail",
            "raw_ref": "dhcpv6.log",
        }
    stop = threading.Event()
    thread = threading.Thread(
        target=dhcpv6_server_loop,
        args=(sock,),
        kwargs={
            "server_ip": "fe80::2",
            "prefix": "fd00:1::/64",
            "dns": dns,
            "log_path": log,
            "stop": stop,
        },
        daemon=True,
    )
    thread.start()
    try:
        observed = probe_dhcpv6(
            "::1",
            sock.getsockname()[1],
            timeout=2,
        )
    finally:
        stop.set()
        sock.close()
        thread.join(timeout=2)
    expected_dns = dns is not None
    passed = observed.get("ok") is True and observed.get("dns_present") is expected_dns
    return {
        "ts": _now(),
        "event": "p1.onboarding.control",
        "id": case_id,
        "kind": "dhcpv6",
        "observed": observed,
        "status": "pass" if passed else "fail",
        "raw_ref": "dhcpv6.log",
    }


def run_onboarding_control_plane_smoke(
    out_dir: str | Path,
) -> dict[str, Any]:
    """验证 DHCPv4、DHCPv6 与 RA 控制面；不证明任一固件入网行为。"""

    root = Path(out_dir)
    root.mkdir(parents=True, exist_ok=True)
    dhcpv4_log = root / "dhcpv4.log"
    dhcpv6_log = root / "dhcpv6.log"
    dhcpv4_log.write_text("", encoding="utf-8", newline="\n")
    dhcpv6_log.write_text("", encoding="utf-8", newline="\n")
    cases = [
        _dhcpv4_case(
            case_id="dhcpv4-offer-with-dns",
            dns="192.168.0.2",
            lease_s=120,
            log=dhcpv4_log,
        ),
        _dhcpv4_case(
            case_id="dhcpv4-dns-omitted",
            dns=None,
            lease_s=120,
            log=dhcpv4_log,
        ),
        _dhcpv4_case(
            case_id="dhcpv4-short-lease",
            dns="192.168.0.2",
            lease_s=1,
            log=dhcpv4_log,
        ),
        _dhcpv6_case(
            case_id="dhcpv6-advertise-with-dns",
            dns="fd00:1::53",
            log=dhcpv6_log,
        ),
        _dhcpv6_case(
            case_id="dhcpv6-dns-omitted",
            dns=None,
            log=dhcpv6_log,
        ),
    ]
    ra_with_dns = parse_router_advertisement(
        build_router_advertisement(
            src="fe80::2",
            prefix="fd00:1::/64",
            dns="fd00:1::53",
        )
    )
    cases.append(
        {
            "ts": _now(),
            "event": "p1.onboarding.control",
            "id": "ra-prefix-and-rdnss",
            "kind": "ra",
            "observed": ra_with_dns,
            "status": (
                "pass"
                if ra_with_dns["prefixes"]
                and ra_with_dns["dns"] == ["fd00:1::53"]
                else "fail"
            ),
            "raw_ref": "events.jsonl",
        }
    )
    ra_without_dns = parse_router_advertisement(
        build_router_advertisement(
            src="fe80::2",
            prefix="fd00:2::/64",
        )
    )
    cases.append(
        {
            "ts": _now(),
            "event": "p1.onboarding.control",
            "id": "ra-dns-omitted",
            "kind": "ra",
            "observed": ra_without_dns,
            "status": (
                "pass"
                if ra_without_dns["prefixes"]
                and not ra_without_dns["dns"]
                else "fail"
            ),
            "raw_ref": "events.jsonl",
        }
    )
    fallback_ipv4_available = False
    fallback = {
        "ipv4_available": fallback_ipv4_available,
        "ra_prefix_present": bool(ra_without_dns["prefixes"]),
        "selected_family": (
            "ipv6-only"
            if not fallback_ipv4_available and ra_without_dns["prefixes"]
            else "unconfigured"
        ),
    }
    cases.append(
        {
            "ts": _now(),
            "event": "p1.onboarding.control",
            "id": "ipv6-only-fallback-state",
            "kind": "state-machine",
            "observed": fallback,
            "status": (
                "pass"
                if fallback["selected_family"] == "ipv6-only"
                else "fail"
            ),
            "raw_ref": "events.jsonl",
        }
    )
    passed = all(case["status"] == "pass" for case in cases)
    _write_events(root / "events.jsonl", cases)
    payload = {
        "schema": _ONBOARDING_SCHEMA,
        "generated_at": _now(),
        "status": "PASS" if passed else "FAIL",
        "evidence_class": "control-plane-self-test",
        "device_evidence": False,
        "cases": cases,
        "summary": {
            "total": len(cases),
            "pass": sum(case["status"] == "pass" for case in cases),
            "fail": sum(case["status"] == "fail" for case in cases),
        },
        "limitations": [
            "本自测验证报文语义和服务控制能力，不证明固件采用 DHCPv4/DHCPv6/RA。",
            "IPv6-only 是状态机控制面用例，不是设备实际回退行为。",
            "租约过期仅验证字段和窗口可观测，真实过期后的重租必须由设备源 flow 证明。",
        ],
    }
    _dump(root / "summary.json", payload)
    lines = [
        "# P1-01 入网引导控制面自测",
        "",
        f"- 状态：**{payload['status']}**",
        f"- 通过：{payload['summary']['pass']}/{payload['summary']['total']}",
        "- 证据等级：控制面自测，**不具设备 E1/E2 资格**",
        "",
        "| 用例 | 结果 |",
        "|---|---|",
        *[f"| `{case['id']}` | {case['status'].upper()} |" for case in cases],
        "",
        "设备是否采用对应地址、网关、DNS 及回退路径仍需 FirmAE/物理设备实测。",
    ]
    (root / "summary.md").write_text(
        "\n".join(lines) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    manifest_files = [
        "dhcpv4.log",
        "dhcpv6.log",
        "events.jsonl",
        "summary.json",
        "summary.md",
    ]
    (root / "manifest.sha256").write_text(
        "".join(
            f"{_sha256(root / name)}  {name}\n"
            for name in manifest_files
            if (root / name).is_file()
        ),
        encoding="utf-8",
        newline="\n",
    )
    return payload


def _run_tcp_server_case(
    *,
    case_id: str,
    server: Any,
    probe: Any,
) -> dict[str, Any]:
    thread = threading.Thread(
        target=server.serve_forever,
        kwargs={"poll_interval": 0.05},
        daemon=True,
    )
    thread.start()
    try:
        observed = probe("127.0.0.1", server.server_address[1])
    except (OSError, ValueError) as exc:
        observed = {"ok": False, "error": str(exc)}
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
    return {
        "ts": _now(),
        "event": "p1.eastwest.control",
        "id": case_id,
        "observed": observed,
        "status": "pass" if observed.get("ok") is True else "fail",
        "raw_ref": "eastwest.log",
    }


def _raw_rtsp_get(server: str, port: int) -> dict[str, Any]:
    with socket.create_connection((server, port), timeout=2) as conn:
        conn.sendall(
            f"GET rtsp://{server}:{port}/stream RTSP/1.0\r\n"
            "CSeq: 7\r\n\r\n".encode("ascii")
        )
        response = conn.recv(4096).decode("ascii", "replace")
    return {
        "ok": response.startswith("RTSP/1.0 405"),
        "status_line": response.splitlines()[0] if response else "",
    }


def _raw_onvif_wrong_path(server: str, port: int) -> dict[str, Any]:
    body = b"<Envelope/>"
    with socket.create_connection((server, port), timeout=2) as conn:
        conn.sendall(
            b"POST /not-onvif HTTP/1.1\r\n"
            + f"Host: {server}:{port}\r\n".encode("ascii")
            + f"Content-Length: {len(body)}\r\n".encode("ascii")
            + b"Connection: close\r\n\r\n"
            + body
        )
        response = conn.recv(4096).decode("latin-1", "replace")
    return {
        "ok": response.startswith("HTTP/1.1 404")
        or response.startswith("HTTP/1.0 404"),
        "status_line": response.splitlines()[0] if response else "",
    }


def run_eastwest_control_plane_smoke(
    out_dir: str | Path,
) -> dict[str, Any]:
    """验证 RTSP/ONVIF/MQTT 受控服务及允许/拒绝语义。

    该结果是应用协议控制面自测，不代表设备、NVR 或控制器行为；网络
    forward 的 allow/deny 仍由拓扑计划和运行回执单独验证。
    """

    root = Path(out_dir)
    root.mkdir(parents=True, exist_ok=True)
    log = root / "eastwest.log"
    log.write_text("", encoding="utf-8", newline="\n")
    cases = [
        _run_tcp_server_case(
            case_id="rtsp-options-allowed",
            server=serve_rtsp("127.0.0.1", 0, log),
            probe=lambda host, port: probe_rtsp(host, port, timeout=2),
        ),
        _run_tcp_server_case(
            case_id="rtsp-get-denied",
            server=serve_rtsp("127.0.0.1", 0, log),
            probe=_raw_rtsp_get,
        ),
        _run_tcp_server_case(
            case_id="onvif-device-service-allowed",
            server=serve_onvif("127.0.0.1", 0, log),
            probe=lambda host, port: probe_onvif(host, port, timeout=2),
        ),
        _run_tcp_server_case(
            case_id="onvif-wrong-path-denied",
            server=serve_onvif("127.0.0.1", 0, log),
            probe=_raw_onvif_wrong_path,
        ),
        _run_tcp_server_case(
            case_id="mqtt-connect-publish-ping-allowed",
            server=serve_mqtt("127.0.0.1", 0, log),
            probe=lambda host, port: probe_mqtt(host, port, timeout=2),
        ),
    ]
    passed = all(case["status"] == "pass" for case in cases)
    _write_events(root / "events.jsonl", cases)
    payload = {
        "schema": _EASTWEST_SCHEMA,
        "generated_at": _now(),
        "status": "PASS" if passed else "FAIL",
        "evidence_class": "control-plane-self-test",
        "device_evidence": False,
        "cases": cases,
        "summary": {
            "total": len(cases),
            "pass": sum(case["status"] == "pass" for case in cases),
            "fail": sum(case["status"] == "fail" for case in cases),
        },
        "limitations": [
            "本自测只证明 RTSP/ONVIF/MQTT 受控服务与探针可工作。",
            "应用方法/路径拒绝不等于网络 forward 拒绝；后者必须由 nft 计数和回执证明。",
            "未接入真实摄像头、NVR 或控制器，不能生成厂商设备结论。",
        ],
    }
    _dump(root / "summary.json", payload)
    lines = [
        "# P1-04 东西向协议控制面自测",
        "",
        f"- 状态：**{payload['status']}**",
        f"- 通过：{payload['summary']['pass']}/{payload['summary']['total']}",
        "- 证据等级：控制面自测，**不具设备 E1/E2 资格**",
        "",
        "| 用例 | 结果 |",
        "|---|---|",
        *[f"| `{case['id']}` | {case['status'].upper()} |" for case in cases],
        "",
        "网络路径的允许/拒绝必须另由受控拓扑 forward 计数验证。",
    ]
    (root / "summary.md").write_text(
        "\n".join(lines) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    manifest_files = [
        "eastwest.log",
        "events.jsonl",
        "summary.json",
        "summary.md",
    ]
    (root / "manifest.sha256").write_text(
        "".join(
            f"{_sha256(root / name)}  {name}\n"
            for name in manifest_files
            if (root / name).is_file()
        ),
        encoding="utf-8",
        newline="\n",
    )
    return payload


def _service_case(
    *,
    case_id: str,
    kind: str,
    server: Any,
    host: str,
    status: int | None = None,
    cert: str | Path | None = None,
    port: int | None = None,
) -> dict[str, Any]:
    thread = None
    if server is not None:
        thread = threading.Thread(
            target=server.serve_forever,
            kwargs={"poll_interval": 0.05},
            daemon=True,
        )
        thread.start()
        port = server.server_address[1]
    try:
        observed = probe_service_fault(
            "127.0.0.1",
            port or 0,
            kind,
            host=host,
            status=status,
            cert=cert,
            timeout=2,
        )
    except (OSError, ValueError) as exc:
        observed = {"ok": False, "error": str(exc)}
    finally:
        if server is not None:
            server.shutdown()
            server.server_close()
            if thread is not None:
                thread.join(timeout=2)
    return {
        "ts": _now(),
        "event": "p1.service-fault.control",
        "id": case_id,
        "kind": kind,
        "expected": {"status": status} if status is not None else {"kind": kind},
        "observed": observed,
        "status": "pass" if observed.get("ok") is True else "fail",
        "raw_ref": "service-fault.log",
    }


def run_service_control_plane_smoke(
    out_dir: str | Path,
) -> dict[str, Any]:
    """在真实回环 TCP/TLS 上验证服务异常注入器；不具设备证据资格。"""

    root = Path(out_dir)
    root.mkdir(parents=True, exist_ok=True)
    log = root / "service-fault.log"
    log.write_text("", encoding="utf-8", newline="\n")
    cases: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="shadownet-service-fault-") as temp:
        temp_root = Path(temp)
        cert, key = generate_cert(
            temp_root / "correct",
            ["update.shadownet.test"],
        )
        wrong_cert, wrong_key = generate_cert(
            temp_root / "wrong",
            ["wrong-host.shadownet.invalid"],
        )
        expired_cert, expired_key = generate_cert(
            temp_root / "expired",
            ["update.shadownet.test"],
            not_before="20200101000000Z",
            not_after="20200102000000Z",
        )
        for case_id, status in (
            ("service-http-200", 200),
            ("service-http-429", 429),
            ("service-http-503", 503),
        ):
            server = serve_https(
                "127.0.0.1",
                0,
                cert,
                key,
                status=status,
                retry_after_s=30 if status == 429 else None,
            )
            cases.append(
                _service_case(
                    case_id=case_id,
                    kind="https-status",
                    server=server,
                    host="update.shadownet.test",
                    status=status,
                )
            )
        cases.append(
            _service_case(
                case_id="service-tls-cert-invalid",
                kind="tls-cert-invalid",
                server=serve_https(
                    "127.0.0.1",
                    0,
                    wrong_cert,
                    wrong_key,
                ),
                host="update.shadownet.test",
                cert=wrong_cert,
            )
        )
        cases.append(
            _service_case(
                case_id="service-tls-cert-expired",
                kind="tls-cert-expired",
                server=serve_https(
                    "127.0.0.1",
                    0,
                    expired_cert,
                    expired_key,
                ),
                host="update.shadownet.test",
                cert=expired_cert,
            )
        )
        cases.append(
            _service_case(
                case_id="service-tls-reset",
                kind="tls-reset",
                server=serve_service_fault("127.0.0.1", 0, "reset", log),
                host="update.shadownet.test",
            )
        )
        cases.append(
            _service_case(
                case_id="service-http-malformed",
                kind="http-malformed",
                server=serve_service_fault("127.0.0.1", 0, "malformed", log),
                host="update.shadownet.test",
            )
        )
        held = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        held.bind(("127.0.0.1", 0))
        closed_port = held.getsockname()[1]
        held.close()
        cases.append(
            _service_case(
                case_id="service-https-unreachable",
                kind="https-unreachable",
                server=None,
                host="update.shadownet.test",
                port=closed_port,
            )
        )

    passed = all(case["status"] == "pass" for case in cases)
    _write_events(root / "events.jsonl", cases)
    payload = {
        "schema": _SERVICE_SCHEMA,
        "generated_at": _now(),
        "status": "PASS" if passed else "FAIL",
        "evidence_class": "control-plane-self-test",
        "device_evidence": False,
        "cases": cases,
        "summary": {
            "total": len(cases),
            "pass": sum(case["status"] == "pass" for case in cases),
            "fail": sum(case["status"] == "fail" for case in cases),
        },
        "limitations": [
            "本自测只证明服务异常注入器与探针可工作，不证明设备 fail-open。",
            "设备是否回退到明文/IP 直连必须由设备源 flow、日志和策略回放证明。",
            "自测未放宽企业默认拒绝策略，也未生成固件 verdict。",
        ],
    }
    _dump(root / "summary.json", payload)
    lines = [
        "# P1-03 服务异常控制面自测",
        "",
        f"- 状态：**{payload['status']}**",
        f"- 通过：{payload['summary']['pass']}/{payload['summary']['total']}",
        "- 证据等级：控制面自测，**不具设备 E1/E2 资格**",
        "- 范围：正常响应、429、503、证书主机名不匹配、证书过期、TLS 重置、"
        "畸形 HTTP、不可达",
        "",
        "| 用例 | 结果 |",
        "|---|---|",
        *[f"| `{case['id']}` | {case['status'].upper()} |" for case in cases],
    ]
    (root / "summary.md").write_text(
        "\n".join(lines) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    manifest_files = [
        "service-fault.log",
        "events.jsonl",
        "summary.json",
        "summary.md",
    ]
    (root / "manifest.sha256").write_text(
        "".join(
            f"{_sha256(root / name)}  {name}\n"
            for name in manifest_files
            if (root / name).is_file()
        ),
        encoding="utf-8",
        newline="\n",
    )
    return payload


def build_wan_recovery_commands(
    logical: LogicalPlan, *, disconnected_s: int = 60
) -> tuple[PlannedCommand, ...]:
    """生成 WAN 断连/恢复命令；调用方必须在受控执行器中运行。"""

    if isinstance(disconnected_s, bool) or not 1 <= disconnected_s <= 3600:
        raise ValueError("disconnected_s 必须在 1..3600")
    topology = logical.routed_topology
    if topology is None:
        raise ValueError("WAN 故障需要 routed_vlan 逻辑拓扑")
    return (
        PlannedCommand(
            id="fault-wan-down",
            argv=(
                "ip",
                "link",
                "set",
                topology.router_guest_iface,
                "down",
            ),
            namespace=topology.router_namespace,
            timeout_s=15,
        ),
        PlannedCommand(
            id="fault-wan-disconnected",
            argv=("sleep", str(disconnected_s)),
            timeout_s=disconnected_s + 5,
        ),
        PlannedCommand(
            id="fault-wan-up",
            argv=(
                "ip",
                "link",
                "set",
                topology.router_guest_iface,
                "up",
            ),
            namespace=topology.router_namespace,
            timeout_s=15,
        ),
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="src.shadownet.faults")
    sub = parser.add_subparsers(dest="command", required=True)
    smoke = sub.add_parser("smoke")
    smoke.add_argument(
        "--out",
        default="materials/shadownet/p1-fault-smoke",
    )
    smoke.add_argument("--timeout", type=float, default=0.4)
    service_smoke = sub.add_parser("service-smoke")
    service_smoke.add_argument(
        "--out",
        default="materials/shadownet/p1-service-fault-smoke",
    )
    eastwest_smoke = sub.add_parser("eastwest-smoke")
    eastwest_smoke.add_argument(
        "--out",
        default="materials/shadownet/p1-eastwest-smoke",
    )
    onboarding_smoke = sub.add_parser("onboarding-smoke")
    onboarding_smoke.add_argument(
        "--out",
        default="materials/shadownet/p1-onboarding-smoke",
    )
    args = parser.parse_args(argv)
    if args.command == "smoke":
        payload = run_control_plane_smoke(args.out, timeout_s=args.timeout)
        print(json.dumps(payload["summary"], ensure_ascii=False, sort_keys=True))
        return 0 if payload["status"] == "PASS" else 1
    if args.command == "service-smoke":
        payload = run_service_control_plane_smoke(args.out)
        print(json.dumps(payload["summary"], ensure_ascii=False, sort_keys=True))
        return 0 if payload["status"] == "PASS" else 1
    if args.command == "eastwest-smoke":
        payload = run_eastwest_control_plane_smoke(args.out)
        print(json.dumps(payload["summary"], ensure_ascii=False, sort_keys=True))
        return 0 if payload["status"] == "PASS" else 1
    if args.command == "onboarding-smoke":
        payload = run_onboarding_control_plane_smoke(args.out)
        print(json.dumps(payload["summary"], ensure_ascii=False, sort_keys=True))
        return 0 if payload["status"] == "PASS" else 1
    return 2


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
