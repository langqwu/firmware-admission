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

_HANDLED_SERVICE_KINDS = frozenset({"dns", "http", "https", "ntp"})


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
    cert_dir = pcap.parent / "certs"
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


_SINK_KINDS = ("http", "https", "ntp")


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


def _log_path(pcap_path: str, name: str) -> str:
    return (Path(pcap_path).parent / f"{name}.log").as_posix()


def _cert_command(logical: LogicalPlan) -> PlannedCommand:
    hosts = ",".join(logical.dns_hosts) or "shadownet.local"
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
    return _cmd(
        f"sink-{service.kind}-{service.name}{suffix}",
        *argv,
        kind="background",
        timeout_s=None,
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
            commands.append(_service_command(logical, service, ip, label))
    return commands


def _sink_ready_command(logical: LogicalPlan) -> PlannedCommand | None:
    """等 HTTP/HTTPS 假服务真正在监听后再发探针，避免冷启动被误判成拦截。"""
    addrs = [
        f"{ip}:{service.port}"
        for service in _sink_services(logical.scenario)
        if service.kind != "ntp"
        for _label, ip in _sink_targets(logical)
    ]
    if not addrs:
        return None
    argv = ["python3", "-m", "src.shadownet.services", "wait-listen"]
    for addr in dict.fromkeys(addrs):
        argv.extend(["--addr", addr])
    return _cmd("sink-ready", *argv, timeout_s=25)


def _probe_commands(logical: LogicalPlan) -> list[PlannedCommand]:
    """stub 模式下自测：DNS 解析、HTTP/HTTPS/NTP 应答是否真的通。"""
    assert logical.namespace is not None
    probes: list[PlannedCommand] = []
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
                _cmd(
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


def render_command_plan(logical: LogicalPlan) -> CommandPlan:
    """把逻辑拓扑渲染成有序命令与 LIFO teardown。"""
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
    pcap_path: str | Path | None = None,
) -> CommandPlan:
    return render_command_plan(
        build_logical_plan(scenario, run_id, tap=tap, pcap_path=pcap_path)
    )
