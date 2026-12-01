"""把场景编译成网络拓扑命令计划（SN-3）。

只生成命令，不执行。stub 模式在独立 netns 里起一台“影子设备”；
firmae 模式复用 FirmAE 已存在的 tap，不创建 netns。
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from src.shadownet.model import (
    CommandPlan,
    EgressRule,
    PlannedCommand,
    Scenario,
    Segment,
    ServiceSpec,
)

__all__ = [
    "DEFAULT_OUTPUT_DIR",
    "DEFAULT_PCAP_DIR",
    "LogicalPlan",
    "build_command_plan",
    "build_logical_plan",
    "render_command_plan",
]

DEFAULT_OUTPUT_DIR = Path("materials/shadownet/runs")
DEFAULT_PCAP_DIR = Path("data/shadownet")

_HANDLED_SERVICE_KINDS = frozenset({"dns", "http"})


@dataclass(frozen=True)
class LogicalPlan:
    run_id: str
    scenario: Scenario
    mode: str
    namespace: str | None
    host_iface: str
    guest_iface: str | None
    host_ip: str
    guest_ip: str
    sink_ip: str
    prefix: int
    pcap_path: str
    nft_table: str
    dns_hosts: tuple[str, ...]
    deferred_services: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "mode": self.mode,
            "namespace": self.namespace,
            "host_iface": self.host_iface,
            "guest_iface": self.guest_iface,
            "host_ip": self.host_ip,
            "guest_ip": self.guest_ip,
            "sink_ip": self.sink_ip,
            "prefix": self.prefix,
            "pcap_path": self.pcap_path,
            "nft_table": self.nft_table,
            "dns_hosts": list(self.dns_hosts),
            "deferred_services": list(self.deferred_services),
            "scenario": {
                "id": self.scenario.meta.id,
                "name": self.scenario.meta.name,
                "profile": self.scenario.meta.profile,
                "egress_default": self.scenario.egress_default,
                "ingress_default": self.scenario.ingress_default,
                "ingress_rules": [asdict(rule) for rule in self.scenario.ingress_rules],
                "egress_allow": [asdict(rule) for rule in self.scenario.egress_allow],
                "egress_deny": [asdict(rule) for rule in self.scenario.egress_deny],
                "assurance_min": self.scenario.compliance.assurance_min,
                "required_checks": list(self.scenario.compliance.required_checks),
            },
        }


def _digest(run_id: str) -> str:
    return hashlib.sha1(run_id.encode("utf-8")).hexdigest()


def _slug(text: str, limit: int = 24) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "-", text).strip("-._")[:limit] or "run"


def _check_run_id(run_id: str) -> str:
    if not isinstance(run_id, str) or not run_id.strip():
        raise ValueError("run_id 必须是非空字符串")
    text = run_id.strip()
    if "/" in text or "\\" in text or text in {".", ".."} or ".." in text:
        raise ValueError(f"run_id 不能包含路径分隔符或 ..: {run_id!r}")
    return text


def _check_iface(name: str, field: str) -> str:
    if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", name):
        raise ValueError(f"{field} 必须是 1-15 位接口名: {name!r}")
    return name


def _firmware_segment(scenario: Scenario) -> Segment:
    for segment in scenario.segments:
        if segment.attach == "firmware":
            return segment
    raise ValueError("场景缺少 attach=firmware 的网段")


def _is_hostname(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return True
    return False


def _dns_hosts(scenario: Scenario) -> tuple[str, ...]:
    hosts: list[str] = []
    for service in scenario.services:
        if service.kind == "dns":
            hosts.extend(service.records)
    for rule in (*scenario.egress_allow, *scenario.egress_deny):
        hosts.append(rule.host)
    return tuple(dict.fromkeys(host for host in hosts if _is_hostname(host)))


def _deferred_services(scenario: Scenario) -> tuple[str, ...]:
    return tuple(
        dict.fromkeys(
            service.kind
            for service in scenario.services
            if service.kind not in _HANDLED_SERVICE_KINDS
        )
    )


def build_logical_plan(
    scenario: Scenario,
    run_id: str,
    *,
    tap: str | None = None,
    pcap_path: str | Path | None = None,
) -> LogicalPlan:
    """把场景与运行 ID 编译成确定性的逻辑拓扑。"""
    run_id = _check_run_id(run_id)
    firmware = _firmware_segment(scenario)
    digest = _digest(run_id)
    mode = "firmae" if tap is not None else "stub"
    namespace = None if tap is not None else f"admission-{_slug(run_id)}-{digest[:6]}"
    host_iface = _check_iface(tap, "tap") if tap is not None else f"admh{digest[:8]}"
    guest_iface = None if tap is not None else f"admg{digest[:8]}"
    pcap = Path(pcap_path) if pcap_path is not None else DEFAULT_PCAP_DIR / run_id / "capture.pcap"
    return LogicalPlan(
        run_id=run_id,
        scenario=scenario,
        mode=mode,
        namespace=namespace,
        host_iface=host_iface,
        guest_iface=guest_iface,
        host_ip=firmware.gateway,
        guest_ip=scenario.guest.ip,
        sink_ip=scenario.guest.sink_ip,
        prefix=scenario.guest.prefix,
        pcap_path=pcap.as_posix(),
        nft_table=f"admission_{digest[:8]}",
        dns_hosts=_dns_hosts(scenario),
        deferred_services=_deferred_services(scenario),
    )


def _cmd(
    cid: str,
    *argv: str,
    kind: str = "foreground",
    namespace: str | None = None,
    timeout_s: int | None = 15,
    artifact: str | None = None,
) -> PlannedCommand:
    return PlannedCommand(
        id=cid,
        argv=tuple(argv),
        kind=kind,
        namespace=namespace,
        timeout_s=timeout_s,
        artifact=artifact,
    )


def _idempotent(cid: str, script: str) -> PlannedCommand:
    return PlannedCommand(id=cid, argv=("sh", "-c", script), timeout_s=15)


def _http_services(scenario: Scenario) -> tuple[ServiceSpec, ...]:
    return tuple(service for service in scenario.services if service.kind == "http")


def _log_path(pcap_path: str, name: str) -> str:
    return (Path(pcap_path).parent / f"{name}.log").as_posix()


def render_command_plan(logical: LogicalPlan) -> CommandPlan:
    """把逻辑拓扑渲染成有序命令与 LIFO teardown。"""
    namespace = logical.namespace
    pcap_dir = Path(logical.pcap_path).parent
    commands: list[PlannedCommand] = [
        _cmd("mkdir-pcap", "mkdir", "-p", pcap_dir.as_posix()),
    ]

    if logical.mode == "stub":
        assert logical.guest_iface is not None
        assert namespace is not None
        commands.extend(
            [
                _cmd("netns-add", "ip", "netns", "add", namespace),
                _cmd(
                    "veth-add",
                    "ip",
                    "link",
                    "add",
                    logical.host_iface,
                    "type",
                    "veth",
                    "peer",
                    "name",
                    logical.guest_iface,
                ),
                _cmd(
                    "veth-move",
                    "ip",
                    "link",
                    "set",
                    logical.guest_iface,
                    "netns",
                    namespace,
                ),
                _cmd(
                    "veth-host-addr",
                    "ip",
                    "addr",
                    "replace",
                    f"{logical.host_ip}/{logical.prefix}",
                    "dev",
                    logical.host_iface,
                ),
                _cmd("veth-host-up", "ip", "link", "set", logical.host_iface, "up"),
                _cmd(
                    "host-sink-addr",
                    "ip",
                    "addr",
                    "replace",
                    f"{logical.sink_ip}/{logical.prefix}",
                    "dev",
                    logical.host_iface,
                ),
                _cmd("ns-loopback", "ip", "link", "set", "lo", "up", namespace=namespace),
                _cmd(
                    "veth-guest-addr",
                    "ip",
                    "addr",
                    "replace",
                    f"{logical.guest_ip}/{logical.prefix}",
                    "dev",
                    logical.guest_iface,
                    namespace=namespace,
                ),
                _cmd(
                    "veth-guest-up",
                    "ip",
                    "link",
                    "set",
                    logical.guest_iface,
                    "up",
                    namespace=namespace,
                ),
                _cmd(
                    "ns-default-route",
                    "ip",
                    "route",
                    "replace",
                    "default",
                    "via",
                    logical.host_ip,
                    "dev",
                    logical.guest_iface,
                    namespace=namespace,
                ),
            ]
        )
    else:
        commands.extend(
            [
                _cmd(
                    "tap-sink-addr",
                    "ip",
                    "addr",
                    "replace",
                    f"{logical.sink_ip}/{logical.prefix}",
                    "dev",
                    logical.host_iface,
                ),
                _cmd("tap-up", "ip", "link", "set", logical.host_iface, "up"),
            ]
        )

    commands.append(
        _cmd(
            "dnsmasq",
            "dnsmasq",
            "--no-daemon",
            "--conf-file=/dev/null",
            f"--listen-address={logical.host_ip}",
            "--bind-interfaces",
            "--no-resolv",
            "--no-hosts",
            f"--address=/#/{logical.sink_ip}",
            "--log-queries",
            "--log-facility=-",
            kind="background",
            timeout_s=None,
            artifact=_log_path(logical.pcap_path, "dnsmasq"),
        )
    )

    for service in _http_services(logical.scenario):
        commands.append(
            _cmd(
                f"sink-http-{service.name}",
                "python3",
                "-m",
                "http.server",
                str(service.port),
                "--bind",
                service.listen,
                kind="background",
                timeout_s=None,
                artifact=_log_path(logical.pcap_path, f"http-{service.name}"),
            )
        )

    commands.extend(
        [
            _cmd("nft-table", "nft", "add", "table", "inet", logical.nft_table),
            _cmd(
                "nft-forward-chain",
                "nft",
                f"add chain inet {logical.nft_table} forward "
                f"{{ type filter hook forward priority 0; policy accept; }}",
            ),
            _cmd(
                "nft-drop-in",
                "nft",
                "add",
                "rule",
                "inet",
                logical.nft_table,
                "forward",
                "iifname",
                logical.host_iface,
                "counter",
                "drop",
            ),
            _cmd(
                "nft-drop-out",
                "nft",
                "add",
                "rule",
                "inet",
                logical.nft_table,
                "forward",
                "oifname",
                logical.host_iface,
                "counter",
                "drop",
            ),
        ]
    )

    commands.append(
        _cmd(
            "capture",
            "tcpdump",
            "-i",
            logical.host_iface,
            "-U",
            "-s",
            str(logical.scenario.capture.snaplen),
            "-w",
            logical.pcap_path,
            logical.scenario.capture.filter,
            kind="background",
            timeout_s=None,
            artifact=_log_path(logical.pcap_path, "tcpdump"),
        )
    )

    if logical.mode == "stub":
        for index, host in enumerate(logical.dns_hosts, start=1):
            commands.append(
                _cmd(
                    f"probe-dns-{index}-{_slug(host, 20)}",
                    "dig",
                    "+short",
                    "+time=2",
                    "+tries=1",
                    f"@{logical.host_ip}",
                    host,
                    namespace=namespace,
                    timeout_s=5,
                )
            )
        http_services = _http_services(logical.scenario)
        if http_services:
            service = http_services[0]
            commands.append(
                _cmd(
                    "probe-sink-http",
                    "curl",
                    "-sS",
                    "-f",
                    "-o",
                    "/dev/null",
                    "-w",
                    "%{http_code}",
                    "--max-time",
                    "5",
                    f"http://{service.listen}:{service.port}/",
                    namespace=namespace,
                    timeout_s=10,
                )
            )

    teardown: list[PlannedCommand] = []
    if logical.mode == "stub":
        assert logical.guest_iface is not None
        assert namespace is not None
        teardown.extend(
            [
                _idempotent("td-netns", f"ip netns del {namespace} 2>/dev/null || true"),
                _idempotent(
                    "td-veth",
                    f"ip link del {logical.host_iface} 2>/dev/null || true",
                ),
            ]
        )
    else:
        teardown.append(
            _idempotent(
                "td-sink-addr",
                f"ip addr del {logical.sink_ip}/{logical.prefix} "
                f"dev {logical.host_iface} 2>/dev/null || true",
            )
        )
    teardown.append(
        _idempotent(
            "td-nft",
            f"nft delete table inet {logical.nft_table} 2>/dev/null || true",
        )
    )

    return CommandPlan(
        run_id=logical.run_id,
        commands=tuple(commands),
        teardown=tuple(teardown),
        metadata=logical.to_dict(),
    )


def build_command_plan(
    scenario: Scenario,
    run_id: str,
    *,
    tap: str | None = None,
    pcap_path: str | Path | None = None,
) -> CommandPlan:
    return render_command_plan(
        build_logical_plan(scenario, run_id, tap=tap, pcap_path=pcap_path)
    )
