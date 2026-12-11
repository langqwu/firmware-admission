"""把场景编译成网络拓扑命令计划（SN-3）。

只生成命令，不执行。stub 模式在独立 netns 里起一台“影子设备”；
firmae 模式复用 FirmAE 已存在的 tap，不创建 netns。
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
from dataclasses import asdict, dataclass, replace
from pathlib import Path
from typing import Any

from src.shadownet.model import (
    CommandPlan,
    FaultProfile,
    PlannedCommand,
    Scenario,
    Segment,
    ServiceFaultProfile,
    ServiceSpec,
)

__all__ = [
    "DEFAULT_OUTPUT_DIR",
    "DEFAULT_PCAP_DIR",
    "LogicalPlan",
    "RoutedTopology",
    "build_command_plan",
    "build_logical_plan",
    "render_command_plan",
]

DEFAULT_OUTPUT_DIR = Path("materials/shadownet/runs")
DEFAULT_PCAP_DIR = Path("data/shadownet")

_HANDLED_SERVICE_KINDS = frozenset(
    {"dns", "http", "https", "ntp", "rtsp", "onvif", "mqtt"}
)
_TOPOLOGIES = frozenset({"single_veth", "routed_vlan"})


@dataclass(frozen=True)
class RoutedTopology:
    """跨网段转发所需的 namespace、VLAN 与端点地址。"""

    namespace: str | None
    router_namespace: str
    service_namespace: str
    management_namespace: str
    nvr_namespace: str
    probe_namespace: str
    probe_iface: str
    probe_router_iface: str
    probe_ip: str
    firmware_vlan: int | None
    firmware_vlan_iface: str | None
    guest_iface: str
    router_guest_iface: str
    bridge_iface: str
    vlan_iface: str
    service_router_iface: str
    service_iface: str
    management_router_iface: str
    management_iface: str
    nvr_router_iface: str
    nvr_iface: str
    vlan_id: int
    service_router_ip: str
    service_prefix: int
    update_ip: str
    denied_cloud_ip: str
    management_router_ip: str
    management_prefix: int
    management_ip: str
    nvr_router_ip: str
    nvr_prefix: int
    nvr_ip: str
    nft_table: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class LogicalPlan:
    run_id: str
    scenario: Scenario
    mode: str
    namespace: str | None
    host_iface: str
    guest_iface: str | None
    firmware_vlan: int | None
    host_ip: str
    guest_ip: str
    sink_ip: str
    deny_sink_ip: str
    unknown_sink_ip: str
    prefix: int
    pcap_path: str
    cert_dir: str
    cert_path: str
    key_path: str
    nft_table: str
    dns_hosts: tuple[str, ...]
    deferred_services: tuple[str, ...]
    topology: str = "single_veth"
    routed_topology: RoutedTopology | None = None
    fault_profile: FaultProfile | None = None
    service_fault: ServiceFaultProfile | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "mode": self.mode,
            "topology": self.topology,
            "namespace": self.namespace,
            "host_iface": self.host_iface,
            "guest_iface": self.guest_iface,
            "firmware_vlan": self.firmware_vlan,
            "host_ip": self.host_ip,
            "guest_ip": self.guest_ip,
            "sink_ip": self.sink_ip,
            "deny_sink_ip": self.deny_sink_ip,
            "unknown_sink_ip": self.unknown_sink_ip,
            "prefix": self.prefix,
            "pcap_path": self.pcap_path,
            "cert_dir": self.cert_dir,
            "cert_path": self.cert_path,
            "key_path": self.key_path,
            "nft_table": self.nft_table,
            "dns_hosts": list(self.dns_hosts),
            "deferred_services": list(self.deferred_services),
            "routed_topology": (
                self.routed_topology.to_dict() if self.routed_topology else None
            ),
            "fault_profile": (
                self.fault_profile.to_dict() if self.fault_profile else None
            ),
            "service_fault": (
                self.service_fault.to_dict() if self.service_fault else None
            ),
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


def _check_topology(topology: str) -> str:
    if topology not in _TOPOLOGIES:
        options = ", ".join(sorted(_TOPOLOGIES))
        raise ValueError(f"topology 只接受 {options}，收到 {topology!r}")
    return topology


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


def _segment_by_role(scenario: Scenario, role: str) -> Segment:
    for segment in scenario.segments:
        if segment.role == role:
            return segment
    raise ValueError(f"routed_vlan 需要 role={role} 的网段")


def _named_https_rule(scenario: Scenario, *, allow: bool):
    rules = scenario.egress_allow if allow else scenario.egress_deny
    for rule in rules:
        if _is_hostname(rule.host) and rule.port == 443:
            return rule
    action = "allow" if allow else "deny"
    raise ValueError(f"routed_vlan 需要至少一条响应 {action} 的 HTTPS 域名规则")


def _routed_nvr_ip(scenario: Scenario, service_segment: Segment) -> str:
    for rule in scenario.egress_allow:
        if _is_hostname(rule.host):
            continue
        address = ipaddress.ip_address(rule.host)
        if str(address) in {
            scenario.guest.ip,
            scenario.guest.sink_ip,
            scenario.guest.deny_sink,
            scenario.guest.unknown_sink,
        }:
            continue
        if address not in ipaddress.ip_network(service_segment.cidr):
            return str(address)
    raise ValueError("routed_vlan 需要一条跨网段的显式 IP 允许规则用于东西向验证")


def _host_address(segment: Segment, offset: int, field: str) -> str:
    network = ipaddress.ip_network(segment.cidr)
    address = network.network_address + offset
    if address not in network or address in {
        network.network_address,
        network.broadcast_address,
        ipaddress.ip_address(segment.gateway),
    }:
        raise ValueError(f"{field} 无法在 {segment.cidr} 内分配 .{offset}")
    return str(address)


def _build_routed_topology(scenario: Scenario, logical: LogicalPlan) -> RoutedTopology:
    service = _segment_by_role(scenario, "services")
    management = _segment_by_role(scenario, "management")
    firmware = _firmware_segment(scenario)
    digest = _digest(logical.run_id)
    suffix = digest[:8]
    _named_https_rule(scenario, allow=True)
    _named_https_rule(scenario, allow=False)
    nvr_ip = _routed_nvr_ip(scenario, service)
    nvr_router_ip = next(
        str(segment.gateway)
        for segment in scenario.segments
        if ipaddress.ip_address(nvr_ip) in ipaddress.ip_network(segment.cidr)
    )
    nvr_segment = next(
        segment
        for segment in scenario.segments
        if ipaddress.ip_address(nvr_ip) in ipaddress.ip_network(segment.cidr)
    )
    return RoutedTopology(
        namespace=logical.namespace,
        router_namespace=f"admr-{digest[:6]}",
        service_namespace=f"adms-{digest[:6]}",
        management_namespace=f"admm-{digest[:6]}",
        nvr_namespace=f"admn-{digest[:6]}",
        probe_namespace=(
            logical.namespace
            if logical.namespace is not None
            else f"admp-{digest[:6]}"
        ),
        probe_iface=(
            logical.guest_iface
            if logical.guest_iface is not None
            else f"admq{suffix[:7]}"
        ),
        probe_router_iface=(
            f"admr{suffix[:7]}"
            if logical.guest_iface is not None
            else f"admz{suffix[:7]}"
        ),
        probe_ip=(
            logical.guest_ip
            if logical.namespace is not None
            else _host_address(firmware, 240, "probe_ip")
        ),
        guest_iface=logical.guest_iface or logical.host_iface,
        router_guest_iface=(
            f"admr{suffix[:7]}"
            if logical.guest_iface is not None
            else (
                f"{logical.host_iface}.{logical.firmware_vlan}"
                if logical.firmware_vlan is not None
                else logical.host_iface
            )
        ),
        firmware_vlan=logical.firmware_vlan,
        firmware_vlan_iface=(
            f"{logical.host_iface}.{logical.firmware_vlan}"
            if logical.firmware_vlan is not None
            else None
        ),
        bridge_iface=f"admb{suffix[:7]}",
        vlan_iface=f"admvl{suffix[:6]}",
        service_router_iface=f"admv{suffix[:7]}",
        service_iface=f"adms{suffix[:7]}",
        management_router_iface=f"admx{suffix[:7]}",
        management_iface=f"admm{suffix[:7]}",
        nvr_router_iface=f"admw{suffix[:7]}",
        nvr_iface=f"admn{suffix[:7]}",
        vlan_id=100,
        service_router_ip=service.gateway,
        service_prefix=ipaddress.ip_network(service.cidr).prefixlen,
        update_ip=_host_address(service, 10, "update_ip"),
        denied_cloud_ip=_host_address(service, 20, "denied_cloud_ip"),
        management_router_ip=management.gateway,
        management_prefix=ipaddress.ip_network(management.cidr).prefixlen,
        management_ip=_host_address(management, 10, "management_ip"),
        nvr_router_ip=nvr_router_ip,
        nvr_prefix=ipaddress.ip_network(nvr_segment.cidr).prefixlen,
        nvr_ip=nvr_ip,
        nft_table=logical.nft_table,
    )


def build_logical_plan(
    scenario: Scenario,
    run_id: str,
    *,
    tap: str | None = None,
    firmware_vlan: int | None = None,
    pcap_path: str | Path | None = None,
    topology: str = "single_veth",
    fault_profile: FaultProfile | str | None = None,
    service_fault: ServiceFaultProfile | str | None = None,
) -> LogicalPlan:
    """把场景与运行 ID 编译成确定性的逻辑拓扑。"""
    run_id = _check_run_id(run_id)
    topology = _check_topology(topology)
    profile = (
        FaultProfile.parse(fault_profile)
        if isinstance(fault_profile, str)
        else fault_profile
    )
    if profile is not None and not isinstance(profile, FaultProfile):
        raise ValueError("fault_profile 必须是 FaultProfile、字符串或 None")
    service_profile = (
        ServiceFaultProfile.parse(service_fault)
        if isinstance(service_fault, str)
        else service_fault
    )
    if service_profile is not None and not isinstance(
        service_profile, ServiceFaultProfile
    ):
        raise ValueError("service_fault 必须是 ServiceFaultProfile、字符串或 None")
    if profile is not None and service_profile is not None:
        raise ValueError("fault_profile 与 service_fault 不能在同一次运行中混用")
    if profile is not None and profile.kind == "wan-down-up" and topology != "routed_vlan":
        raise ValueError("wan-down-up 故障只支持 routed_vlan 拓扑")
    if (
        profile is not None
        and profile.is_ntp
        and not any(service.kind == "ntp" for service in scenario.services)
    ):
        raise ValueError("NTP 故障 profile 需要场景定义 kind=ntp 服务")
    if service_profile is not None and not any(
        service.kind == service_profile.protocol for service in scenario.services
    ):
        raise ValueError(
            f"service fault 需要场景定义 kind={service_profile.protocol} 服务"
        )
    if (
        service_profile is not None
        and topology == "routed_vlan"
        and service_profile.protocol != "https"
    ):
        raise ValueError("routed_vlan 当前只支持 HTTPS service fault")
    if firmware_vlan is not None:
        if isinstance(firmware_vlan, bool) or not isinstance(firmware_vlan, int):
            raise ValueError("firmware_vlan 必须是整数")
        if not 1 <= firmware_vlan <= 4094:
            raise ValueError("firmware_vlan 必须在 1..4094")
        if tap is None:
            raise ValueError("firmware_vlan 只能用于 FirmAE tap 模式")
    firmware = _firmware_segment(scenario)
    digest = _digest(run_id)
    mode = "firmae" if tap is not None else "stub"
    namespace = None if tap is not None else f"admission-{_slug(run_id)}-{digest[:6]}"
    host_iface = _check_iface(tap, "tap") if tap is not None else f"admh{digest[:8]}"
    guest_iface = None if tap is not None else f"admg{digest[:8]}"
    pcap = Path(pcap_path) if pcap_path is not None else DEFAULT_PCAP_DIR / run_id / "capture.pcap"
    cert_dir = pcap.parent / "certs"
    logical = LogicalPlan(
        run_id=run_id,
        scenario=scenario,
        mode=mode,
        namespace=namespace,
        host_iface=host_iface,
        guest_iface=guest_iface,
        firmware_vlan=firmware_vlan,
        host_ip=firmware.gateway,
        guest_ip=scenario.guest.ip,
        sink_ip=scenario.guest.sink_ip,
        deny_sink_ip=scenario.guest.deny_sink,
        unknown_sink_ip=scenario.guest.unknown_sink,
        prefix=scenario.guest.prefix,
        pcap_path=pcap.as_posix(),
        cert_dir=cert_dir.as_posix(),
        cert_path=(cert_dir / "cert.pem").as_posix(),
        key_path=(cert_dir / "key.pem").as_posix(),
        nft_table=f"admission_{digest[:8]}",
        dns_hosts=_dns_hosts(scenario),
        deferred_services=_deferred_services(scenario),
        topology=topology,
        fault_profile=profile,
        service_fault=service_profile,
    )
    if topology == "routed_vlan":
        logical = replace(
            logical,
            routed_topology=_build_routed_topology(scenario, logical),
        )
    return logical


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


def _idempotent(
    cid: str, script: str, *, namespace: str | None = None
) -> PlannedCommand:
    return PlannedCommand(
        id=cid,
        argv=("sh", "-c", script),
        namespace=namespace,
        timeout_s=15,
    )


_SINK_KINDS = ("http", "https", "ntp", "rtsp", "onvif", "mqtt")


def _sink_services(scenario: Scenario) -> tuple[ServiceSpec, ...]:
    return tuple(service for service in scenario.services if service.kind in _SINK_KINDS)


def _sink_targets(logical: LogicalPlan) -> list[tuple[str, str]]:
    """三类 sink IP：allowed / denied / unknown，按 IP 去重。"""
    seen: dict[str, str] = {}
    for label, ip in (
        ("allowed", logical.sink_ip),
        ("deny", logical.deny_sink_ip),
        ("unknown", logical.unknown_sink_ip),
    ):
        seen.setdefault(ip, label)
    return [(label, ip) for ip, label in seen.items()]


def _dns_args(logical: LogicalPlan) -> list[str]:
    """allowed/denied 域名按类回答，其余一律落到 unknown sink。"""
    args = [
        f"--address=/{rule.host}/{logical.sink_ip}"
        for rule in logical.scenario.egress_allow
        if _is_hostname(rule.host)
    ]
    args += [
        f"--address=/{rule.host}/{logical.deny_sink_ip}"
        for rule in logical.scenario.egress_deny
        if _is_hostname(rule.host)
    ]
    args.append(f"--address=/#/{logical.unknown_sink_ip}")
    return args


def _dns_fault_command(
    logical: LogicalPlan, bind_ip: str, *, namespace: str | None
) -> PlannedCommand:
    profile = logical.fault_profile
    if profile is None or not profile.is_dns:
        raise ValueError("DNS 故障命令需要 DNS fault profile")
    return _cmd(
        "dns-fault",
        "python3",
        "-m",
        "src.shadownet.services",
        "dns-fault",
        "--bind",
        bind_ip,
        "--port",
        "53",
        "--log",
        _log_path(logical.pcap_path, "dns-fault"),
        "--rule",
        profile.dns_rule or "",
        kind="background",
        namespace=namespace,
        timeout_s=None,
    )


def _log_path(pcap_path: str, name: str) -> str:
    return (Path(pcap_path).parent / f"{name}.log").as_posix()


def _fault_check_command(
    logical: LogicalPlan, server: str, *, namespace: str | None
) -> PlannedCommand:
    profile = logical.fault_profile
    if profile is None:
        raise ValueError("fault-check 需要 fault profile")
    argv = [
        "python3",
        "-m",
        "src.shadownet.services",
        "fault-check",
        "--kind",
        profile.kind,
        "--server",
        server,
    ]
    if profile.hostname:
        argv.extend(["--name", profile.hostname])
    if profile.address:
        argv.extend(["--address", profile.address])
    if profile.rebind_address:
        argv.extend(["--rebind-address", profile.rebind_address])
    if profile.kind == "ntp-offset":
        argv.extend(["--offset-s", str(profile.offset_s)])
    argv.extend(["--timeout", "5"])
    return _cmd(
        "fault-check",
        *argv,
        namespace=namespace,
        timeout_s=12,
    )


def _cert_command(logical: LogicalPlan) -> PlannedCommand:
    if (
        logical.service_fault is not None
        and logical.service_fault.kind == "tls-cert-invalid"
    ):
        hosts = "wrong-host.shadownet.invalid"
    else:
        hosts = ",".join(logical.dns_hosts) or "shadownet.local"
    expiry_args = (
        [
            "--not-before",
            "20200101000000Z",
            "--not-after",
            "20200102000000Z",
        ]
        if logical.service_fault is not None
        and logical.service_fault.kind == "tls-cert-expired"
        else []
    )
    return _cmd(
        "cert-gen",
        "python3",
        "-m",
        "src.shadownet.services",
        "cert",
        "--out-dir",
        logical.cert_dir,
        "--hosts",
        hosts,
        *expiry_args,
        timeout_s=60,
    )


def _service_command(
    logical: LogicalPlan, service: ServiceSpec, bind_ip: str, label: str
) -> PlannedCommand:
    """假服务自身把 JSONL 写入 --log；因此不设 artifact，避免 spawn 时截断日志。

    stub 只有一对 veth + 若干 sink IP，服务一律绑在 sink IP 上；
    场景里的 listen（如 10.99.0.53）描述的是理想分段，当前拓扑不可达。
    """
    suffix = "" if label == "allowed" else f"-{label}"
    log_path = _log_path(logical.pcap_path, f"{service.kind}-{service.name}{suffix}")
    argv = [
        "python3",
        "-m",
        "src.shadownet.services",
        service.kind,
        "--bind",
        bind_ip,
        "--port",
        str(service.port),
        "--log",
        log_path,
    ]
    if service.kind == "https":
        argv.extend(["--cert", logical.cert_path, "--key", logical.key_path])
    if (
        logical.service_fault is not None
        and _is_service_fault_target(logical, service)
        and label == "allowed"
        and logical.service_fault.kind
        in {"http-status", "https-status"}
    ):
        argv.extend(["--status", str(logical.service_fault.status)])
        if logical.service_fault.status == 429:
            argv.extend(["--retry-after-s", "30"])
    if (
        service.kind == "ntp"
        and logical.fault_profile is not None
        and logical.fault_profile.is_ntp
    ):
        argv.extend(
            [
                "--mode",
                logical.fault_profile.ntp_mode or "sync",
                "--offset-s",
                str(logical.fault_profile.offset_s or 0.0),
            ]
        )
    return _cmd(
        f"sink-{service.kind}-{service.name}{suffix}",
        *argv,
        kind="background",
        timeout_s=None,
    )


def _is_service_fault_target(
    logical: LogicalPlan, service: ServiceSpec
) -> bool:
    profile = logical.service_fault
    return profile is not None and service.kind == profile.protocol


def _service_fault_command(
    logical: LogicalPlan,
    service: ServiceSpec,
    bind_ip: str,
    label: str,
    *,
    command_id: str | None = None,
    namespace: str | None = None,
) -> PlannedCommand:
    profile = logical.service_fault
    if profile is None:
        raise ValueError("service fault 命令需要 service_fault")
    mode = "reset" if profile.kind == "tls-reset" else "malformed"
    suffix = "" if label == "allowed" else f"-{label}"
    return _cmd(
        command_id or f"sink-{service.kind}-{service.name}{suffix}",
        "python3",
        "-m",
        "src.shadownet.services",
        "service-fault",
        "--bind",
        bind_ip,
        "--port",
        str(service.port),
        "--mode",
        mode,
        "--log",
        _log_path(
            logical.pcap_path,
            f"{service.kind}-{service.name}{suffix}-fault",
        ),
        kind="background",
        namespace=namespace,
        timeout_s=None,
    )


def _service_fault_check_command(
    logical: LogicalPlan,
    service: ServiceSpec,
    host: str,
    bind_ip: str,
    *,
    namespace: str | None,
) -> PlannedCommand:
    profile = logical.service_fault
    if profile is None:
        raise ValueError("service-fault-check 需要 service_fault")
    argv = [
        "python3",
        "-m",
        "src.shadownet.services",
        "service-fault-check",
        "--kind",
        profile.kind,
        "--server",
        bind_ip,
        "--port",
        str(service.port),
        "--host",
        host,
        "--timeout",
        "5",
    ]
    if profile.status is not None:
        argv.extend(["--status", str(profile.status)])
    if profile.kind in {"tls-cert-invalid", "tls-cert-expired"}:
        argv.extend(["--cert", logical.cert_path])
    return _cmd(
        "service-fault-check",
        *argv,
        namespace=namespace,
        timeout_s=12,
    )


def _sink_service_commands(logical: LogicalPlan) -> list[PlannedCommand]:
    """HTTP/HTTPS 在每类 sink IP 上都起一份：没有这份“应答方”，就分不清
    “策略拦住了”和“对面本来就没服务”，误杀率/漏放率也就无从验证。"""
    commands: list[PlannedCommand] = []
    for service in _sink_services(logical.scenario):
        if service.kind == "ntp":
            commands.append(_service_command(logical, service, logical.sink_ip, "allowed"))
            continue
        for label, ip in _sink_targets(logical):
            fault_target = (
                label == "allowed"
                and _is_service_fault_target(logical, service)
            )
            if fault_target and logical.service_fault is not None:
                if logical.service_fault.kind == "https-unreachable":
                    continue
                if logical.service_fault.kind in {
                    "tls-reset",
                    "http-malformed",
                }:
                    commands.append(
                        _service_fault_command(logical, service, ip, label)
                    )
                    continue
            commands.append(_service_command(logical, service, ip, label))
    return commands


def _sink_ready_command(logical: LogicalPlan) -> PlannedCommand | None:
    """等 HTTP/HTTPS 假服务真正在监听后再发探针，避免冷启动被误判成拦截。"""
    addrs = [
        f"{ip}:{service.port}"
        for service in _sink_services(logical.scenario)
        if service.kind != "ntp"
        for _label, ip in _sink_targets(logical)
        if not (
            _label == "allowed"
            and _is_service_fault_target(logical, service)
            and logical.service_fault is not None
            and logical.service_fault.kind == "https-unreachable"
        )
    ]
    if not addrs:
        return None
    argv = ["python3", "-m", "src.shadownet.services", "wait-listen"]
    for addr in dict.fromkeys(addrs):
        argv.extend(["--addr", addr])
    return _cmd("sink-ready", *argv, timeout_s=25)


def _probe_commands(logical: LogicalPlan) -> list[PlannedCommand]:
    """stub 模式下自测：DNS、媒体、ONVIF、MQTT 与普通服务是否真的通。"""
    assert logical.namespace is not None
    probes: list[PlannedCommand] = []
    if logical.fault_profile is not None and logical.fault_profile.is_dns:
        probes.append(
            _fault_check_command(
                logical,
                logical.host_ip,
                namespace=logical.namespace,
            )
        )
    else:
        for index, host in enumerate(logical.dns_hosts, start=1):
            probes.append(
                _cmd(
                    f"probe-dns-{index}-{_slug(host, 20)}",
                    "python3",
                    "-m",
                    "src.shadownet.services",
                    "dns-probe",
                    "--server",
                    logical.host_ip,
                    "--name",
                    host,
                    "--timeout",
                    "3",
                    namespace=logical.namespace,
                    timeout_s=10,
                )
            )
    vhost = logical.dns_hosts[0] if logical.dns_hosts else logical.sink_ip
    for service in _sink_services(logical.scenario):
        if service.kind == "ntp":
            probes.append(
                _fault_check_command(
                    logical,
                    logical.sink_ip,
                    namespace=logical.namespace,
                )
                if logical.fault_profile is not None
                and logical.fault_profile.is_ntp
                else _cmd(
                    f"probe-sink-{service.kind}-{service.name}",
                    "python3",
                    "-m",
                    "src.shadownet.services",
                    "ntp-probe",
                    "--server",
                    logical.sink_ip,
                    "--timeout",
                    "3",
                    namespace=logical.namespace,
                    timeout_s=10,
                )
            )
            continue
        if _is_service_fault_target(logical, service):
            probes.append(
                _service_fault_check_command(
                    logical,
                    service,
                    vhost,
                    logical.sink_ip,
                    namespace=logical.namespace,
                )
            )
            continue
        if service.kind in {"rtsp", "onvif", "mqtt"}:
            probes.append(
                _cmd(
                    f"probe-sink-{service.kind}-{service.name}",
                    "python3",
                    "-m",
                    "src.shadownet.services",
                    f"{service.kind}-probe",
                    "--server",
                    logical.sink_ip,
                    "--port",
                    str(service.port),
                    "--timeout",
                    "3",
                    namespace=logical.namespace,
                    timeout_s=10,
                )
            )
            continue
        scheme = "https" if service.kind == "https" else "http"
        extra = ["-k"] if scheme == "https" else []
        # --resolve 让请求带上真实 Host/SNI，而不是裸 IP
        probes.append(
            _cmd(
                f"probe-sink-{service.kind}-{service.name}",
                "curl",
                "-sS",
                "-f",
                *extra,
                "-o",
                "/dev/null",
                "-w",
                "%{http_code}",
                "--max-time",
                "5",
                "--resolve",
                f"{vhost}:{service.port}:{logical.sink_ip}",
                f"{scheme}://{vhost}:{service.port}/",
                namespace=logical.namespace,
                timeout_s=10,
            )
        )
    return probes


_TCP_LISTENER = (
    "import socket,sys\n"
    "s=socket.socket(socket.AF_INET,socket.SOCK_STREAM)\n"
    "s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)\n"
    "s.bind((sys.argv[1],int(sys.argv[2])))\n"
    "s.listen(16)\n"
    "while True:\n"
    " c,_=s.accept(); c.close()"
)


def _routed_https_command(
    logical: LogicalPlan, topology: RoutedTopology, bind_ip: str, label: str
) -> PlannedCommand:
    service = next(
        (item for item in logical.scenario.services if item.kind == "https"), None
    )
    if service is None:
        raise ValueError("routed_vlan 需要 https 服务定义")
    log_path = _log_path(logical.pcap_path, f"https-{label}")
    argv = [
        "python3",
        "-m",
        "src.shadownet.services",
        "https",
        "--bind",
        bind_ip,
        "--port",
        str(service.port),
        "--log",
        log_path,
        "--cert",
        logical.cert_path,
        "--key",
        logical.key_path,
    ]
    if (
        label == "update"
        and _is_service_fault_target(logical, service)
        and logical.service_fault is not None
        and logical.service_fault.kind == "https-status"
    ):
        argv.extend(["--status", str(logical.service_fault.status)])
        if logical.service_fault.status == 429:
            argv.extend(["--retry-after-s", "30"])
    return _cmd(
        f"sink-https-{label}",
        *argv,
        kind="background",
        namespace=topology.service_namespace,
        timeout_s=None,
    )


def _routed_ntp_command(
    logical: LogicalPlan, topology: RoutedTopology
) -> PlannedCommand:
    profile = logical.fault_profile
    if profile is None or not profile.is_ntp:
        raise ValueError("routed NTP 故障命令需要 NTP fault profile")
    service = next(
        (item for item in logical.scenario.services if item.kind == "ntp"),
        None,
    )
    if service is None:
        raise ValueError("routed NTP 故障需要场景定义 kind=ntp 服务")
    return _cmd(
        "sink-ntp-fault",
        "python3",
        "-m",
        "src.shadownet.services",
        "ntp",
        "--bind",
        topology.update_ip,
        "--port",
        str(service.port),
        "--log",
        _log_path(logical.pcap_path, "ntp-fault"),
        "--mode",
        profile.ntp_mode or "sync",
        "--offset-s",
        str(profile.offset_s or 0.0),
        kind="background",
        namespace=topology.service_namespace,
        timeout_s=None,
    )


def _routed_tcp_listener(
    cid: str, namespace: str, bind_ip: str, port: int
) -> PlannedCommand:
    return _cmd(
        cid,
        "python3",
        "-c",
        _TCP_LISTENER,
        bind_ip,
        str(port),
        kind="background",
        namespace=namespace,
        timeout_s=None,
    )


def _routed_wait_ready(
    cid: str, namespace: str, addresses: tuple[str, ...]
) -> PlannedCommand:
    argv = [
        "python3",
        "-m",
        "src.shadownet.services",
        "wait-listen",
        "--timeout",
        "15",
    ]
    for address in addresses:
        argv.extend(["--addr", address])
    return _cmd(cid, *argv, namespace=namespace, timeout_s=20)


def _routed_nft_rule(
    topology: RoutedTopology, cid: str, *match: str, action: str, comment: str
) -> PlannedCommand:
    return _cmd(
        cid,
        "nft",
        "add",
        "rule",
        "inet",
        topology.nft_table,
        "forward",
        *match,
        "counter",
        action,
        "comment",
        f'"{comment}"',
        namespace=topology.router_namespace,
    )


def _routed_protocol_specs(
    logical: LogicalPlan, topology: RoutedTopology
) -> tuple[tuple[str, str, int, str], ...]:
    """返回 (kind, bind_ip, port, namespace)，地址由路由拓扑分配。"""

    specs: list[tuple[str, str, int, str]] = []
    for service in logical.scenario.services:
        if service.kind in {"rtsp", "onvif"}:
            specs.append(
                (
                    service.kind,
                    topology.nvr_ip,
                    service.port,
                    topology.nvr_namespace,
                )
            )
        elif service.kind == "mqtt":
            specs.append(
                (
                    service.kind,
                    topology.update_ip,
                    service.port,
                    topology.service_namespace,
                )
            )
    return tuple(specs)


def _routed_protocol_command(
    logical: LogicalPlan,
    spec: tuple[str, str, int, str],
) -> PlannedCommand:
    kind, bind_ip, port, namespace = spec
    return _cmd(
        f"sink-{kind}",
        "python3",
        "-m",
        "src.shadownet.services",
        kind,
        "--bind",
        bind_ip,
        "--port",
        str(port),
        "--log",
        _log_path(logical.pcap_path, kind),
        kind="background",
        namespace=namespace,
        timeout_s=None,
    )


def _routed_protocol_probes(
    logical: LogicalPlan, topology: RoutedTopology
) -> list[PlannedCommand]:
    probes: list[PlannedCommand] = []
    for kind, bind_ip, port, _namespace in _routed_protocol_specs(
        logical, topology
    ):
        if kind == "rtsp":
            continue
        probes.append(
            _cmd(
                f"probe-forward-allow-{kind}",
                "python3",
                "-m",
                "src.shadownet.services",
                f"{kind}-probe",
                "--server",
                bind_ip,
                "--port",
                str(port),
                "--timeout",
                "3",
                namespace=topology.probe_namespace,
                timeout_s=10,
            )
        )
    return probes


def _routed_protocol_deny_probes(
    logical: LogicalPlan, topology: RoutedTopology
) -> list[PlannedCommand]:
    probes: list[PlannedCommand] = []
    for kind, _bind_ip, port, _namespace in _routed_protocol_specs(
        logical, topology
    ):
        probes.append(
            _cmd(
                f"probe-forward-deny-{kind}-management",
                "python3",
                "-c",
                (
                    "import socket,sys\n"
                    "s=socket.socket(); s.settimeout(2)\n"
                    f"rc=s.connect_ex(({topology.management_ip!r},{port}))\n"
                    "sys.exit(0 if rc else 1)"
                ),
                namespace=topology.probe_namespace,
                timeout_s=10,
            )
        )
    return probes


def _routed_probe_commands(
    logical: LogicalPlan, topology: RoutedTopology
) -> list[PlannedCommand]:
    update_rule = _named_https_rule(logical.scenario, allow=True)
    cloud_rule = _named_https_rule(logical.scenario, allow=False)
    https_service = next(
        (item for item in logical.scenario.services if item.kind == "https"),
        None,
    )
    management_denied = (
        "import socket,sys\n"
        "s=socket.socket(); s.settimeout(2)\n"
        f"rc=s.connect_ex(({topology.management_ip!r},22))\n"
        "sys.exit(0 if rc else 1)"
    )
    east_west_allowed = (
        "import socket,sys\n"
        "s=socket.socket(); s.settimeout(2)\n"
        f"rc=s.connect_ex(({topology.nvr_ip!r},554))\n"
        "sys.exit(0 if rc==0 else 1)"
    )
    deny_cloud = (
        "if curl -sS -f -k --noproxy '*' --max-time 3 "
        f"--resolve {cloud_rule.host}:443:{topology.denied_cloud_ip} "
        f"https://{cloud_rule.host}:443/ >/dev/null 2>&1; then "
        "echo unexpected-allow; exit 1; else echo blocked; fi"
    )
    return [
        (
            _service_fault_check_command(
                logical,
                https_service,
                update_rule.host,
                topology.update_ip,
                namespace=topology.probe_namespace,
            )
            if https_service is not None and logical.service_fault is not None
            else _cmd(
                "probe-forward-allow-update",
                "curl",
                "-sS",
                "-f",
                "-k",
                "--noproxy",
                "*",
                "--max-time",
                "4",
                "--resolve",
                f"{update_rule.host}:443:{topology.update_ip}",
                f"https://{update_rule.host}:443/",
                namespace=topology.probe_namespace,
                timeout_s=10,
            )
        ),
        _cmd(
            "probe-forward-deny-cloud",
            "sh",
            "-c",
            deny_cloud,
            namespace=topology.probe_namespace,
            timeout_s=10,
        ),
        _cmd(
            "probe-forward-deny-management",
            "python3",
            "-c",
            management_denied,
            namespace=topology.probe_namespace,
            timeout_s=10,
        ),
        _cmd(
            "probe-forward-allow-east-west",
            "python3",
            "-c",
            east_west_allowed,
            namespace=topology.probe_namespace,
            timeout_s=10,
        ),
    ]


def _render_routed_command_plan(
    logical: LogicalPlan, *, capture_s: int = 0, dhcp: bool = True
) -> CommandPlan:
    topology = logical.routed_topology
    assert topology is not None
    wan_commands: tuple[PlannedCommand, ...] = ()
    if logical.fault_profile is not None and logical.fault_profile.kind == "wan-down-up":
        from src.shadownet.faults import build_wan_recovery_commands

        wan_commands = build_wan_recovery_commands(
            logical,
            disconnected_s=logical.fault_profile.disconnected_s or 0,
        )
    pcap_dir = Path(logical.pcap_path).parent
    namespaces = tuple(
        dict.fromkeys(
            namespace
            for namespace in (
                topology.namespace,
                topology.probe_namespace,
                topology.router_namespace,
                topology.service_namespace,
                topology.management_namespace,
                topology.nvr_namespace,
            )
            if namespace is not None
        )
    )
    commands: list[PlannedCommand] = [
        _cmd("mkdir-pcap", "mkdir", "-p", pcap_dir.as_posix()),
        _cert_command(logical),
        *(
            [
                _cmd(
                    "netns-add-guest",
                    "ip",
                    "netns",
                    "add",
                    topology.namespace,
                )
            ]
            if topology.namespace is not None
            else []
        ),
        *[
            _cmd(f"netns-add-{name}", "ip", "netns", "add", namespace)
            for name, namespace in (
                ("router", topology.router_namespace),
                ("services", topology.service_namespace),
                ("management", topology.management_namespace),
                ("nvr", topology.nvr_namespace),
            )
        ],
        *(
            [
                _cmd(
                    "netns-add-probe",
                    "ip",
                    "netns",
                    "add",
                    topology.probe_namespace,
                )
            ]
            if topology.probe_namespace != topology.namespace
            else []
        ),
        *[
            _cmd(
                f"ns-loopback-{name}",
                "ip",
                "link",
                "set",
                "lo",
                "up",
                namespace=namespace,
            )
            for name, namespace in (
                ("router", topology.router_namespace),
                ("services", topology.service_namespace),
                ("management", topology.management_namespace),
                ("nvr", topology.nvr_namespace),
            )
        ],
        *(
            [
                _cmd(
                    "ns-loopback-guest",
                    "ip",
                    "link",
                    "set",
                    "lo",
                    "up",
                    namespace=topology.namespace,
                )
            ]
            if topology.namespace is not None
            else []
        ),
        *(
            [
                _cmd(
                    "ns-loopback-probe",
                    "ip",
                    "link",
                    "set",
                    "lo",
                    "up",
                    namespace=topology.probe_namespace,
                )
            ]
            if topology.probe_namespace != topology.namespace
            else []
        ),
        _cmd(
            "bridge-add",
            "ip",
            "link",
            "add",
            topology.bridge_iface,
            "type",
            "bridge",
            namespace=topology.router_namespace,
        ),
        _cmd(
            "bridge-vlan-filtering",
            "ip",
            "link",
            "set",
            topology.bridge_iface,
            "type",
            "bridge",
            "vlan_filtering",
            "1",
            namespace=topology.router_namespace,
        ),
        *(
            [
                _cmd(
                    "guest-router-veth",
                    "ip",
                    "link",
                    "add",
                    topology.guest_iface,
                    "type",
                    "veth",
                    "peer",
                    "name",
                    topology.router_guest_iface,
                ),
                _cmd(
                    "guest-router-veth-guest",
                    "ip",
                    "link",
                    "set",
                    topology.guest_iface,
                    "netns",
                    topology.namespace,
                ),
                _cmd(
                    "guest-router-veth-router",
                    "ip",
                    "link",
                    "set",
                    topology.router_guest_iface,
                    "netns",
                    topology.router_namespace,
                ),
            ]
            if topology.namespace is not None
            else [
                _cmd(
                    "tap-move-router",
                    "ip",
                    "link",
                    "set",
                    topology.guest_iface,
                    "netns",
                    topology.router_namespace,
                )
            ]
        ),
        *(
            [
                _cmd(
                    "tap-parent-up",
                    "ip",
                    "link",
                    "set",
                    topology.guest_iface,
                    "up",
                    namespace=topology.router_namespace,
                ),
                _cmd(
                    "firmware-vlan-move-router",
                    "ip",
                    "link",
                    "set",
                    topology.firmware_vlan_iface,
                    "netns",
                    topology.router_namespace,
                ),
                _cmd(
                    "firmware-vlan-up",
                    "ip",
                    "link",
                    "set",
                    topology.firmware_vlan_iface,
                    "up",
                    namespace=topology.router_namespace,
                ),
            ]
            if logical.mode == "firmae" and logical.firmware_vlan is not None
            else []
        ),
        _cmd("bridge-add-port", "ip", "link", "set", topology.router_guest_iface, "master", topology.bridge_iface, namespace=topology.router_namespace),
        _cmd("bridge-vlan-add-guest", "bridge", "vlan", "add", "dev", topology.router_guest_iface, "vid", str(topology.vlan_id), "pvid", "untagged", namespace=topology.router_namespace),
        _cmd("bridge-vlan-add-self", "bridge", "vlan", "add", "dev", topology.bridge_iface, "vid", str(topology.vlan_id), "self", namespace=topology.router_namespace),
        _cmd("vlan-interface-add", "ip", "link", "add", "link", topology.bridge_iface, "name", topology.vlan_iface, "type", "vlan", "id", str(topology.vlan_id), namespace=topology.router_namespace),
        _cmd("router-vlan-addr", "ip", "addr", "replace", f"{logical.host_ip}/{logical.prefix}", "dev", topology.vlan_iface, namespace=topology.router_namespace),
        _cmd("bridge-up", "ip", "link", "set", topology.bridge_iface, "up", namespace=topology.router_namespace),
        _cmd("router-guest-port-up", "ip", "link", "set", topology.router_guest_iface, "up", namespace=topology.router_namespace),
        _cmd("router-vlan-up", "ip", "link", "set", topology.vlan_iface, "up", namespace=topology.router_namespace),
        *(
            [
                _cmd(
                    "guest-vlan-addr",
                    "ip",
                    "addr",
                    "replace",
                    f"{logical.guest_ip}/{logical.prefix}",
                    "dev",
                    topology.guest_iface,
                    namespace=topology.namespace,
                ),
                _cmd(
                    "guest-vlan-up",
                    "ip",
                    "link",
                    "set",
                    topology.guest_iface,
                    "up",
                    namespace=topology.namespace,
                ),
                _cmd(
                    "guest-default-route",
                    "ip",
                    "route",
                    "replace",
                    "default",
                    "via",
                    logical.host_ip,
                    "dev",
                    topology.guest_iface,
                    namespace=topology.namespace,
                ),
            ]
            if topology.namespace is not None
            else []
        ),
        *(
            [
                _cmd(
                    "probe-router-veth",
                    "ip",
                    "link",
                    "add",
                    topology.probe_iface,
                    "type",
                    "veth",
                    "peer",
                    "name",
                    topology.probe_router_iface,
                ),
                _cmd(
                    "probe-router-veth-probe",
                    "ip",
                    "link",
                    "set",
                    topology.probe_iface,
                    "netns",
                    topology.probe_namespace,
                ),
                _cmd(
                    "probe-router-veth-router",
                    "ip",
                    "link",
                    "set",
                    topology.probe_router_iface,
                    "netns",
                    topology.router_namespace,
                ),
                _cmd(
                    "probe-bridge-add-port",
                    "ip",
                    "link",
                    "set",
                    topology.probe_router_iface,
                    "master",
                    topology.bridge_iface,
                    namespace=topology.router_namespace,
                ),
                _cmd(
                    "probe-bridge-vlan-add",
                    "bridge",
                    "vlan",
                    "add",
                    "dev",
                    topology.probe_router_iface,
                    "vid",
                    str(topology.vlan_id),
                    "pvid",
                    "untagged",
                    namespace=topology.router_namespace,
                ),
                _cmd(
                    "probe-bridge-port-up",
                    "ip",
                    "link",
                    "set",
                    topology.probe_router_iface,
                    "up",
                    namespace=topology.router_namespace,
                ),
                _cmd(
                    "probe-vlan-addr",
                    "ip",
                    "addr",
                    "replace",
                    f"{topology.probe_ip}/{logical.prefix}",
                    "dev",
                    topology.probe_iface,
                    namespace=topology.probe_namespace,
                ),
                _cmd(
                    "probe-vlan-up",
                    "ip",
                    "link",
                    "set",
                    topology.probe_iface,
                    "up",
                    namespace=topology.probe_namespace,
                ),
                _cmd(
                    "probe-default-route",
                    "ip",
                    "route",
                    "replace",
                    "default",
                    "via",
                    logical.host_ip,
                    "dev",
                    topology.probe_iface,
                    namespace=topology.probe_namespace,
                ),
            ]
            if topology.probe_namespace != topology.namespace
            else []
        ),
        _cmd("router-ip-forward", "sysctl", "-w", "net.ipv4.ip_forward=1", namespace=topology.router_namespace),
    ]

    for label, router_iface, iface, namespace, router_ip, prefix, hosts in (
        (
            "services",
            topology.service_router_iface,
            topology.service_iface,
            topology.service_namespace,
            topology.service_router_ip,
            topology.service_prefix,
            (topology.update_ip, topology.denied_cloud_ip),
        ),
        (
            "management",
            topology.management_router_iface,
            topology.management_iface,
            topology.management_namespace,
            topology.management_router_ip,
            topology.management_prefix,
            (topology.management_ip,),
        ),
        (
            "nvr",
            topology.nvr_router_iface,
            topology.nvr_iface,
            topology.nvr_namespace,
            topology.nvr_router_ip,
            topology.nvr_prefix,
            (topology.nvr_ip,),
        ),
    ):
        commands.extend(
            [
                _cmd(f"router-{label}-veth", "ip", "link", "add", router_iface, "type", "veth", "peer", "name", iface),
                _cmd(f"router-{label}-veth-router", "ip", "link", "set", router_iface, "netns", topology.router_namespace),
                _cmd(f"router-{label}-veth-peer", "ip", "link", "set", iface, "netns", namespace),
                _cmd(f"router-{label}-addr", "ip", "addr", "replace", f"{router_ip}/{prefix}", "dev", router_iface, namespace=topology.router_namespace),
                _cmd(f"router-{label}-up", "ip", "link", "set", router_iface, "up", namespace=topology.router_namespace),
                _cmd(f"{label}-addr", "ip", "addr", "replace", f"{hosts[0]}/{prefix}", "dev", iface, namespace=namespace),
                *[
                    _cmd(f"{label}-alias-{index}", "ip", "addr", "replace", f"{host}/{prefix}", "dev", iface, namespace=namespace)
                    for index, host in enumerate(hosts[1:], start=2)
                ],
                _cmd(f"{label}-up", "ip", "link", "set", iface, "up", namespace=namespace),
                _cmd(f"{label}-default-route", "ip", "route", "replace", "default", "via", router_ip, "dev", iface, namespace=namespace),
            ]
        )

    firmware_network = ipaddress.ip_network(
        _firmware_segment(logical.scenario).cidr
    )
    dnsmasq_args = [
        "dnsmasq",
        "--no-daemon",
        "--conf-file=/dev/null",
        f"--listen-address={logical.host_ip}",
        "--bind-interfaces",
        "--no-resolv",
        "--no-hosts",
    ]
    if dhcp:
        dnsmasq_args.extend(
            [
                f"--dhcp-range={firmware_network.network_address + 100},"
                f"{firmware_network.network_address + 150},"
                f"{firmware_network.netmask},12h",
                f"--dhcp-option=3,{logical.host_ip}",
            ]
        )
    dnsmasq_args.extend(
        [
            f"--address=/{_named_https_rule(logical.scenario, allow=True).host}/{topology.update_ip}",
            f"--address=/{_named_https_rule(logical.scenario, allow=False).host}/{topology.denied_cloud_ip}",
            *(
                [f"--address=/#/{topology.denied_cloud_ip}"]
                if logical.scenario.risk.unknown_egress == "deny"
                else []
            ),
            "--log-queries",
            "--log-facility=-",
        ]
    )
    dns_command = (
        _dns_fault_command(
            logical,
            logical.host_ip,
            namespace=topology.router_namespace,
        )
        if logical.fault_profile is not None and logical.fault_profile.is_dns
        else _cmd(
            "dnsmasq",
            *dnsmasq_args,
            kind="background",
            namespace=topology.router_namespace,
            timeout_s=None,
            artifact=_log_path(logical.pcap_path, "dnsmasq"),
        )
    )
    update_service = next(
        (item for item in logical.scenario.services if item.kind == "https"),
        None,
    )
    protocol_specs = _routed_protocol_specs(logical, topology)
    protocol_by_kind = {spec[0]: spec for spec in protocol_specs}
    protocol_commands = [
        _routed_protocol_command(logical, spec)
        for spec in protocol_specs
        if spec[0] != "rtsp"
    ]
    if update_service is None:
        raise ValueError("routed_vlan 需要 https 服务定义")
    if (
        logical.service_fault is not None
        and logical.service_fault.kind == "https-unreachable"
    ):
        update_command = None
    elif (
        logical.service_fault is not None
        and logical.service_fault.kind == "tls-reset"
    ):
        update_command = _service_fault_command(
            logical,
            update_service,
            topology.update_ip,
            "update",
            command_id="sink-https-update",
            namespace=topology.service_namespace,
        )
    else:
        update_command = _routed_https_command(
            logical,
            topology,
            topology.update_ip,
            "update",
        )
    commands.extend(
        [
            dns_command,
            *([update_command] if update_command is not None else []),
            _routed_https_command(logical, topology, topology.denied_cloud_ip, "cloud"),
            *(
                [_routed_ntp_command(logical, topology)]
                if logical.fault_profile is not None
                and logical.fault_profile.is_ntp
                else []
            ),
            _routed_tcp_listener(
                "sink-management-ssh",
                topology.management_namespace,
                topology.management_ip,
                22,
            ),
            *[
                _routed_protocol_command(logical, spec)
                for kind, spec in protocol_by_kind.items()
                if kind == "rtsp"
            ],
            *(
                [
                    _routed_tcp_listener(
                        "sink-nvr-rtsp",
                        topology.nvr_namespace,
                        topology.nvr_ip,
                        554,
                    )
                ]
                if "rtsp" not in protocol_by_kind
                else []
            ),
            *protocol_commands,
            _routed_wait_ready(
                "routed-services-ready",
                topology.service_namespace,
                (
                    *(
                        (f"{topology.update_ip}:443",)
                        if logical.service_fault is None
                        or logical.service_fault.kind != "https-unreachable"
                        else ()
                    ),
                    f"{topology.denied_cloud_ip}:443",
                    *(
                        f"{topology.update_ip}:{spec[2]}"
                        for kind, spec in protocol_by_kind.items()
                        if kind == "mqtt"
                    ),
                ),
            ),
            _routed_wait_ready(
                "routed-management-ready",
                topology.management_namespace,
                (f"{topology.management_ip}:22",),
            ),
            _routed_wait_ready(
                "routed-nvr-ready",
                topology.nvr_namespace,
                (
                    *(
                        f"{topology.nvr_ip}:{spec[2]}"
                        for kind, spec in protocol_by_kind.items()
                        if kind in {"rtsp", "onvif"}
                    ),
                    *(
                        ()
                        if "rtsp" in protocol_by_kind
                        else (f"{topology.nvr_ip}:554",)
                    ),
                ),
            ),
            (
                _fault_check_command(
                    logical,
                    logical.host_ip,
                    namespace=topology.probe_namespace,
                )
                if logical.fault_profile is not None
                and logical.fault_profile.is_dns
                else _cmd(
                    "router-dns-check",
                    "python3",
                    "-m",
                    "src.shadownet.services",
                    "dns-probe",
                    "--server",
                    logical.host_ip,
                    "--name",
                    _named_https_rule(logical.scenario, allow=True).host,
                    "--timeout",
                    "3",
                    namespace=topology.probe_namespace,
                    timeout_s=10,
                )
            ),
            _idempotent(
                "nft-reset",
                f"nft delete table inet {topology.nft_table} 2>/dev/null || true",
                namespace=topology.router_namespace,
            ),
            _cmd(
                "nft-table",
                "nft",
                "add",
                "table",
                "inet",
                topology.nft_table,
                namespace=topology.router_namespace,
            ),
            _cmd(
                "nft-forward-chain",
                "nft",
                f"add chain inet {topology.nft_table} forward "
                "{ type filter hook forward priority 0; policy drop; }",
                namespace=topology.router_namespace,
            ),
            _cmd(
                "nft-postrouting-chain",
                "nft",
                f"add chain inet {topology.nft_table} postrouting "
                "{ type nat hook postrouting priority srcnat; policy accept; }",
                namespace=topology.router_namespace,
            ),
            _cmd(
                "nft-masquerade-nvr",
                "nft",
                "add",
                "rule",
                "inet",
                topology.nft_table,
                "postrouting",
                "oifname",
                topology.nvr_router_iface,
                "masquerade",
                namespace=topology.router_namespace,
            ),
            _routed_nft_rule(
                topology,
                "nft-allow-established",
                "ct",
                "state",
                "established,related",
                action="accept",
                comment="allow-established",
            ),
            _routed_nft_rule(
                topology,
                "nft-allow-update",
                "iifname",
                topology.vlan_iface,
                "ip",
                "daddr",
                f"{topology.update_ip}/32",
                "tcp",
                "dport",
                "443",
                action="accept",
                comment="allow-update",
            ),
            *(
                [
                    _routed_nft_rule(
                        topology,
                        "nft-allow-ntp-fault",
                        "iifname",
                        topology.vlan_iface,
                        "ip",
                        "daddr",
                        f"{topology.update_ip}/32",
                        "udp",
                        "dport",
                        "123",
                        action="accept",
                        comment="allow-ntp-fault",
                    )
                ]
                if logical.fault_profile is not None
                and logical.fault_profile.is_ntp
                else []
            ),
            _routed_nft_rule(
                topology,
                "nft-deny-cloud",
                "iifname",
                topology.vlan_iface,
                "ip",
                "daddr",
                f"{topology.denied_cloud_ip}/32",
                "tcp",
                "dport",
                "443",
                action="drop",
                comment="deny-cloud",
            ),
            _routed_nft_rule(
                topology,
                "nft-deny-management",
                "iifname",
                topology.vlan_iface,
                "ip",
                "daddr",
                f"{topology.management_ip}/32",
                "tcp",
                "dport",
                "22",
                action="drop",
                comment="deny-management",
            ),
            _routed_nft_rule(
                topology,
                "nft-allow-east-west",
                "iifname",
                topology.vlan_iface,
                "ip",
                "daddr",
                f"{topology.nvr_ip}/32",
                "tcp",
                "dport",
                "554",
                action="accept",
                comment="allow-east-west",
            ),
            *[
                _routed_nft_rule(
                    topology,
                    f"nft-allow-{kind}",
                    "iifname",
                    topology.vlan_iface,
                    "ip",
                    "daddr",
                    f"{spec[1]}/32",
                    "tcp",
                    "dport",
                    str(spec[2]),
                    action="accept",
                    comment=f"allow-{kind}",
                )
                for kind, spec in protocol_by_kind.items()
                if kind in {"onvif", "mqtt"}
            ],
            *[
                _routed_nft_rule(
                    topology,
                    f"nft-deny-{kind}-management",
                    "iifname",
                    topology.vlan_iface,
                    "ip",
                    "daddr",
                    f"{topology.management_ip}/32",
                    "tcp",
                    "dport",
                    str(spec[2]),
                    action="drop",
                    comment=f"deny-{kind}-management",
                )
                for kind, spec in protocol_by_kind.items()
            ],
            _routed_nft_rule(
                topology,
                "nft-deny-default",
                "iifname",
                topology.vlan_iface,
                action="drop",
                comment="deny-default",
            ),
            _cmd(
                "capture",
                "tcpdump",
                "-i",
                topology.vlan_iface,
                "-U",
                "-s",
                str(logical.scenario.capture.snaplen),
                "-w",
                logical.pcap_path,
                logical.scenario.capture.filter,
                kind="background",
                namespace=topology.router_namespace,
                timeout_s=None,
                artifact=_log_path(logical.pcap_path, "tcpdump"),
            ),
            *_routed_probe_commands(logical, topology),
            *_routed_protocol_probes(logical, topology),
            *_routed_protocol_deny_probes(logical, topology),
            *(
                [
                    _fault_check_command(
                        logical,
                        topology.update_ip,
                        namespace=topology.probe_namespace,
                    )
                ]
                if logical.fault_profile is not None
                and logical.fault_profile.is_ntp
                else []
            ),
            *wan_commands,
            *(
                [
                    _cmd(
                        "device-capture-window",
                        "sleep",
                        str(capture_s),
                        timeout_s=max(capture_s + 5, 10),
                    )
                ]
                if capture_s > 0
                else []
            ),
            _cmd("settle-capture", "sleep", "1", timeout_s=5),
            _cmd(
                "forward-counters",
                "nft",
                "-j",
                "list",
                "table",
                "inet",
                topology.nft_table,
                namespace=topology.router_namespace,
            ),
        ]
    )

    expected_gone_ifaces = (
        topology.bridge_iface,
        topology.vlan_iface,
        topology.service_router_iface,
        topology.service_iface,
        topology.management_router_iface,
        topology.management_iface,
        topology.nvr_router_iface,
        topology.nvr_iface,
        *(
            (topology.guest_iface, topology.router_guest_iface)
            if topology.namespace is not None
            else (
                topology.probe_iface,
                topology.probe_router_iface,
            )
        ),
    )
    residual_script = (
        "rc=0; "
        + " ".join(
            f'ip netns list | grep -q "^{namespace}" && rc=1;'
            for namespace in namespaces
        )
        + " "
        + " ".join(
            f'ip link show "{iface}" >/dev/null 2>&1 && rc=1;'
            for iface in expected_gone_ifaces
        )
        + f" ip netns exec {topology.router_namespace} nft list table inet "
        f"{topology.nft_table} >/dev/null 2>&1 && rc=1; "
        'if [ "$rc" -ne 0 ]; then echo residual=1; exit 1; fi; echo residual=0'
    )
    teardown: list[PlannedCommand] = [
        PlannedCommand(
            id="td-residual-check",
            argv=("sh", "-c", residual_script),
            timeout_s=15,
        ),
        *[
            _idempotent(
                f"td-netns-{name}",
                f"ip netns del {namespace} 2>/dev/null || true",
            )
            for name, namespace in (
                ("nvr", topology.nvr_namespace),
                ("management", topology.management_namespace),
                ("services", topology.service_namespace),
                ("router", topology.router_namespace),
                *(
                    [("probe", topology.probe_namespace)]
                    if topology.probe_namespace != topology.namespace
                    else []
                ),
                *(
                    [("guest", topology.namespace)]
                    if topology.namespace is not None
                    else []
                ),
            )
        ],
        _idempotent(
            "td-nft",
            f"(if ip netns list | grep -qx {topology.router_namespace}; then "
            f"ip netns exec {topology.router_namespace} nft delete table inet "
            f"{topology.nft_table} 2>/dev/null; fi) || true",
        ),
        *(
            [
                _idempotent(
                    "td-tap-restore",
                    (
                        f"ip netns exec {topology.router_namespace} "
                        f"ip link set {topology.firmware_vlan_iface} netns 1 "
                        "2>/dev/null || true; "
                        if topology.firmware_vlan_iface is not None
                        else ""
                    )
                    + f"ip netns exec {topology.router_namespace} "
                    f"ip link set {topology.guest_iface} netns 1 "
                    "2>/dev/null || true",
                )
            ]
            if topology.namespace is None
            else []
        ),
    ]
    return CommandPlan(
        run_id=logical.run_id,
        commands=tuple(commands),
        teardown=tuple(teardown),
        metadata=logical.to_dict(),
    )


def render_command_plan(
    logical: LogicalPlan, *, capture_s: int = 0, dhcp: bool = True
) -> CommandPlan:
    """把逻辑拓扑渲染成有序命令与 LIFO teardown。"""
    if logical.topology == "routed_vlan":
        return _render_routed_command_plan(
            logical, capture_s=capture_s, dhcp=dhcp
        )
    namespace = logical.namespace
    pcap_dir = Path(logical.pcap_path).parent
    commands: list[PlannedCommand] = [
        _cmd("mkdir-pcap", "mkdir", "-p", pcap_dir.as_posix()),
    ]
    if any(service.kind == "https" for service in logical.scenario.services):
        commands.append(_cert_command(logical))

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
                *[
                    _cmd(
                        f"host-{label}-sink-addr",
                        "ip",
                        "addr",
                        "replace",
                        f"{ip}/{logical.prefix}",
                        "dev",
                        logical.host_iface,
                    )
                    for label, ip in _sink_targets(logical)
                    if ip != logical.sink_ip
                ],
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
                *[
                    _cmd(
                        f"tap-{label}-sink-addr",
                        "ip",
                        "addr",
                        "replace",
                        f"{ip}/{logical.prefix}",
                        "dev",
                        logical.host_iface,
                    )
                    for label, ip in _sink_targets(logical)
                    if ip != logical.sink_ip
                ],
                _cmd("tap-up", "ip", "link", "set", logical.host_iface, "up"),
            ]
        )

    if logical.fault_profile is not None and logical.fault_profile.is_dns:
        commands.append(
            _dns_fault_command(logical, logical.host_ip, namespace=None)
        )
    else:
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
                *_dns_args(logical),
                "--log-queries",
                "--log-facility=-",
                kind="background",
                timeout_s=None,
                artifact=_log_path(logical.pcap_path, "dnsmasq"),
            )
        )

    commands.extend(_sink_service_commands(logical))
    ready = _sink_ready_command(logical)
    if ready is not None:
        commands.append(ready)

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
        commands.extend(_probe_commands(logical))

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
    firmware_vlan: int | None = None,
    pcap_path: str | Path | None = None,
    topology: str = "single_veth",
    fault_profile: FaultProfile | str | None = None,
    service_fault: ServiceFaultProfile | str | None = None,
    capture_s: int = 0,
    dhcp: bool = True,
) -> CommandPlan:
    return render_command_plan(
        build_logical_plan(
            scenario,
            run_id,
            tap=tap,
            firmware_vlan=firmware_vlan,
            pcap_path=pcap_path,
            topology=topology,
            fault_profile=fault_profile,
            service_fault=service_fault,
        ),
        capture_s=capture_s,
        dhcp=dhcp,
    )
