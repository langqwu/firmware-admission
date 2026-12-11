"""场景化影子网络的数据模型（SN-1）。"""

from __future__ import annotations

import ipaddress
import math
import re
import shlex
from dataclasses import dataclass, field
from typing import Any

__all__ = [
    "CaptureSpec",
    "CommandPlan",
    "CommandResult",
    "Compliance",
    "EgressRule",
    "ExecutionResult",
    "FaultProfile",
    "GuestSpec",
    "IngressRule",
    "Limits",
    "PlannedCommand",
    "RiskConfig",
    "Scenario",
    "ScenarioMeta",
    "Segment",
    "ServiceFaultProfile",
    "ServiceSpec",
]

_FAULT_KINDS = frozenset(
    {
        "dns-nxdomain",
        "dns-timeout",
        "dns-wrong-a",
        "dns-rebind",
        "ntp-sync",
        "ntp-offset",
        "ntp-timeout",
        "wan-down-up",
    }
)
_SERVICE_FAULT_KINDS = frozenset(
    {
        "http-status",
        "https-status",
        "tls-cert-invalid",
        "tls-cert-expired",
        "tls-reset",
        "http-malformed",
        "https-unreachable",
    }
)


@dataclass(frozen=True)
class ScenarioMeta:
    id: str
    name: str
    version: int
    profile: str


@dataclass(frozen=True)
class GuestSpec:
    ip: str
    prefix: int
    sink_ip: str
    tap_pattern: str
    ownership: str
    deny_sink_ip: str | None = None
    unknown_sink_ip: str | None = None

    @property
    def deny_sink(self) -> str:
        return self.deny_sink_ip or self.sink_ip

    @property
    def unknown_sink(self) -> str:
        return self.unknown_sink_ip or self.sink_ip


@dataclass(frozen=True)
class Segment:
    id: str
    cidr: str
    gateway: str
    role: str
    attach: str


@dataclass(frozen=True)
class ServiceSpec:
    name: str
    listen: str
    port: int
    proto: str
    kind: str
    records: dict[str, str] = field(default_factory=dict)
    routes: tuple[dict[str, Any], ...] = ()


@dataclass(frozen=True)
class EgressRule:
    id: str
    action: str
    host: str
    port: int
    scheme: str
    reason: str = ""
    vendor: str | None = None
    asn: str | None = None


@dataclass(frozen=True)
class IngressRule:
    id: str
    action: str
    src: str
    dst: str
    proto: str
    port: int


@dataclass(frozen=True)
class Compliance:
    profile: str
    assurance_min: float
    required_checks: tuple[str, ...] = ()


@dataclass(frozen=True)
class RiskConfig:
    overrides: dict[str, dict[str, Any]] = field(default_factory=dict)
    unknown_egress: str = "conditional"


@dataclass(frozen=True)
class CaptureSpec:
    ifaces: tuple[str, ...]
    snaplen: int = 0
    filter: str = "ip or arp"


@dataclass(frozen=True)
class Limits:
    boot_timeout_s: int = 600
    capture_timeout_s: int = 120


@dataclass(frozen=True)
class FaultProfile:
    """单个受控故障 profile；每次运行只允许一个，避免故障因子互相掩盖。"""

    kind: str
    hostname: str | None = None
    address: str | None = None
    rebind_address: str | None = None
    offset_s: float | None = None
    disconnected_s: int | None = None

    def __post_init__(self) -> None:
        if self.kind not in _FAULT_KINDS:
            options = ", ".join(sorted(_FAULT_KINDS))
            raise ValueError(f"fault profile 只接受 {options}，收到 {self.kind!r}")

        name = self.hostname.strip().lower().rstrip(".") if self.hostname else None
        if self.kind.startswith("dns-"):
            if not name:
                raise ValueError(f"{self.kind} 需要域名")
            labels = name.split(".")
            if len(name) > 253 or any(
                not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                for label in labels
            ):
                raise ValueError(f"fault profile 域名非法: {self.hostname!r}")
        elif name is not None:
            raise ValueError(f"{self.kind} 不接受域名")

        first = _fault_ipv4(self.address, "address") if self.address else None
        second = (
            _fault_ipv4(self.rebind_address, "rebind_address")
            if self.rebind_address
            else None
        )
        if self.kind == "dns-wrong-a":
            if first is None or second is not None:
                raise ValueError("dns-wrong-a 必须且只能提供一个错误 A 记录 IPv4")
        elif self.kind == "dns-rebind":
            if first is None or second is None:
                raise ValueError("dns-rebind 必须提供两个 IPv4")
            if first == second:
                raise ValueError("dns-rebind 的两个 IPv4 不能相同")
        elif first is not None or second is not None:
            raise ValueError(f"{self.kind} 不接受 IPv4 地址")

        offset = self.offset_s
        if self.kind == "ntp-offset":
            if (
                isinstance(offset, bool)
                or not isinstance(offset, (int, float))
                or not math.isfinite(float(offset))
                or float(offset) == 0.0
            ):
                raise ValueError("ntp-offset 需要非零有限秒数")
            if abs(float(offset)) > 315_360_000:
                raise ValueError("ntp-offset 绝对值不能超过 315360000 秒")
        elif offset is not None:
            raise ValueError(f"{self.kind} 不接受 offset_s")

        disconnected = self.disconnected_s
        if self.kind == "wan-down-up":
            if (
                isinstance(disconnected, bool)
                or not isinstance(disconnected, int)
                or not 1 <= disconnected <= 3600
            ):
                raise ValueError("wan-down-up 需要 1..3600 的断开秒数")
        elif disconnected is not None:
            raise ValueError(f"{self.kind} 不接受 disconnected_s")

        object.__setattr__(self, "hostname", name)
        object.__setattr__(self, "address", first)
        object.__setattr__(self, "rebind_address", second)
        object.__setattr__(
            self,
            "offset_s",
            float(offset) if self.kind == "ntp-offset" else None,
        )
        object.__setattr__(
            self,
            "disconnected_s",
            disconnected if self.kind == "wan-down-up" else None,
        )

    @classmethod
    def parse(cls, spec: str) -> "FaultProfile":
        if not isinstance(spec, str) or not spec.strip():
            raise ValueError("fault profile 必须是非空字符串")
        text = spec.strip()
        kind, separator, value = text.partition(":")
        value = value.strip()
        if kind not in _FAULT_KINDS:
            options = ", ".join(sorted(_FAULT_KINDS))
            raise ValueError(f"fault profile 只接受 {options}，收到 {kind!r}")

        if kind in {"dns-nxdomain", "dns-timeout"}:
            if not separator or not value or ":" in value:
                raise ValueError(f"{kind} 格式为 {kind}:<hostname>")
            return cls(kind=kind, hostname=value)

        if kind in {"dns-wrong-a", "dns-rebind"}:
            hostname, colon, addresses = value.partition(":")
            if not separator or not colon or not hostname or not addresses:
                suffix = "<hostname>:<ipv4>" if kind == "dns-wrong-a" else "<hostname>:<ipv4>,<ipv4>"
                raise ValueError(f"{kind} 格式为 {kind}:{suffix}")
            if kind == "dns-wrong-a":
                if "," in addresses:
                    raise ValueError("dns-wrong-a 只接受一个 IPv4")
                return cls(kind=kind, hostname=hostname, address=addresses)
            first, comma, second = addresses.partition(",")
            if not comma or not first or not second or "," in second:
                raise ValueError("dns-rebind 必须提供两个逗号分隔的 IPv4")
            return cls(
                kind=kind,
                hostname=hostname,
                address=first,
                rebind_address=second,
            )

        if kind in {"ntp-sync", "ntp-timeout"}:
            if separator:
                raise ValueError(f"{kind} 不接受参数")
            return cls(kind=kind)

        if not separator or not value:
            label = "秒数" if kind == "ntp-offset" else "1..3600 的断开秒数"
            raise ValueError(f"{kind} 需要{label}")
        if kind == "ntp-offset":
            try:
                offset = float(value)
            except ValueError:
                raise ValueError(f"ntp-offset 秒数非法: {value!r}") from None
            return cls(kind=kind, offset_s=offset)
        if not value.isdigit():
            raise ValueError(f"wan-down-up 秒数必须是整数: {value!r}")
        return cls(kind=kind, disconnected_s=int(value))

    @property
    def is_dns(self) -> bool:
        return self.kind.startswith("dns-")

    @property
    def is_ntp(self) -> bool:
        return self.kind.startswith("ntp-")

    @property
    def dns_rule(self) -> str | None:
        if self.kind == "dns-nxdomain":
            return f"{self.hostname}=nxdomain"
        if self.kind == "dns-timeout":
            return f"{self.hostname}=drop"
        if self.kind == "dns-wrong-a":
            return f"{self.hostname}=wrong_a:{self.address}"
        if self.kind == "dns-rebind":
            return (
                f"{self.hostname}=rebind:{self.address},{self.rebind_address}"
            )
        return None

    @property
    def ntp_mode(self) -> str | None:
        if self.kind == "ntp-sync":
            return "sync"
        if self.kind == "ntp-offset":
            return "offset"
        if self.kind == "ntp-timeout":
            return "timeout"
        return None

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "hostname": self.hostname,
            "address": self.address,
            "rebind_address": self.rebind_address,
            "offset_s": self.offset_s,
            "disconnected_s": self.disconnected_s,
        }


def _fault_ipv4(value: str, field: str) -> str:
    try:
        address = ipaddress.IPv4Address(value)
    except ipaddress.AddressValueError:
        raise ValueError(f"{field} 不是 IPv4: {value!r}") from None
    return str(address)


@dataclass(frozen=True)
class ServiceFaultProfile:
    """单个受控服务异常；只作用于允许类更新端点。"""

    kind: str
    status: int | None = None

    def __post_init__(self) -> None:
        if self.kind not in _SERVICE_FAULT_KINDS:
            options = ", ".join(sorted(_SERVICE_FAULT_KINDS))
            raise ValueError(
                f"service fault 只接受 {options}，收到 {self.kind!r}"
            )
        if self.kind in {"http-status", "https-status"}:
            if (
                isinstance(self.status, bool)
                or not isinstance(self.status, int)
                or not 400 <= self.status <= 599
            ):
                raise ValueError(f"{self.kind} 需要 400..599 的 HTTP 状态码")
        elif self.status is not None:
            raise ValueError(f"{self.kind} 不接受 HTTP 状态码")

    @classmethod
    def parse(cls, spec: str) -> "ServiceFaultProfile":
        if not isinstance(spec, str) or not spec.strip():
            raise ValueError("service fault 必须是非空字符串")
        text = spec.strip()
        kind, separator, value = text.partition(":")
        if kind not in _SERVICE_FAULT_KINDS:
            options = ", ".join(sorted(_SERVICE_FAULT_KINDS))
            raise ValueError(
                f"service fault 只接受 {options}，收到 {kind!r}"
            )
        if kind in {"http-status", "https-status"}:
            if not separator or not value.isdigit():
                raise ValueError(f"{kind} 格式为 {kind}:<400..599>")
            return cls(kind=kind, status=int(value))
        if separator:
            raise ValueError(f"{kind} 不接受参数")
        return cls(kind=kind)

    @property
    def protocol(self) -> str:
        if self.kind.startswith("http-"):
            return "http"
        return "https"

    def to_dict(self) -> dict[str, Any]:
        return {"kind": self.kind, "status": self.status}


@dataclass(frozen=True)
class Scenario:
    meta: ScenarioMeta
    guest: GuestSpec
    segments: tuple[Segment, ...]
    services: tuple[ServiceSpec, ...]
    ingress_default: str
    ingress_rules: tuple[IngressRule, ...]
    egress_default: str
    egress_allow: tuple[EgressRule, ...]
    egress_deny: tuple[EgressRule, ...]
    compliance: Compliance
    risk: RiskConfig
    capture: CaptureSpec
    limits: Limits


@dataclass(frozen=True)
class PlannedCommand:
    """一条可执行/可渲染的命令。namespace 表示在 ip netns exec 内执行。"""

    id: str
    argv: tuple[str, ...]
    kind: str = "foreground"
    cwd: str | None = None
    env: dict[str, str] = field(default_factory=dict)
    namespace: str | None = None
    timeout_s: int | None = None
    artifact: str | None = None
    teardown: bool = False
    depends_on: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.id, str) or not self.id.strip():
            raise ValueError("PlannedCommand.id 必须是非空字符串")
        if not self.argv:
            raise ValueError(f"PlannedCommand[{self.id}].argv 不能为空")
        if self.kind not in {"foreground", "background"}:
            raise ValueError(
                f"PlannedCommand[{self.id}].kind 只接受 foreground/background，收到 {self.kind!r}"
            )

    def render(self) -> str:
        argv = list(self.argv)
        if self.env:
            argv = ["env", *[f"{key}={value}" for key, value in sorted(self.env.items())], *argv]
        if self.namespace:
            argv = ["ip", "netns", "exec", self.namespace, *argv]
        line = shlex.join(argv)
        if self.kind == "background":
            line += " &"
        meta = f"# id={self.id} kind={self.kind}"
        if self.cwd:
            meta += f" cwd={self.cwd}"
        if self.timeout_s is not None:
            meta += f" timeout={self.timeout_s}"
        if self.artifact:
            meta += f" artifact={self.artifact}"
        return f"{meta}\n{line}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "argv": list(self.argv),
            "kind": self.kind,
            "cwd": self.cwd,
            "env": dict(self.env),
            "namespace": self.namespace,
            "timeout_s": self.timeout_s,
            "artifact": self.artifact,
            "teardown": self.teardown,
            "depends_on": list(self.depends_on),
        }


@dataclass(frozen=True)
class CommandPlan:
    run_id: str
    commands: tuple[PlannedCommand, ...]
    teardown: tuple[PlannedCommand, ...] = ()
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not isinstance(self.run_id, str) or not self.run_id.strip():
            raise ValueError("CommandPlan.run_id 必须是非空字符串")

    def render(self) -> str:
        lines = [f"# run_id={self.run_id}", "", "# commands"]
        lines.extend(command.render() for command in self.commands)
        lines.extend(["", "# teardown (LIFO)"])
        lines.extend(command.render() for command in reversed(self.teardown))
        return "\n".join(lines) + "\n"

    def to_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "metadata": dict(self.metadata),
            "commands": [command.to_dict() for command in self.commands],
            "teardown": [command.to_dict() for command in self.teardown],
        }


@dataclass(frozen=True)
class CommandResult:
    id: str
    argv: tuple[str, ...]
    returncode: int
    stdout: str = ""
    stderr: str = ""
    timed_out: bool = False
    dry_run: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "argv": list(self.argv),
            "returncode": self.returncode,
            "stdout": self.stdout,
            "stderr": self.stderr,
            "timed_out": self.timed_out,
            "dry_run": self.dry_run,
        }


@dataclass(frozen=True)
class ExecutionResult:
    run_id: str
    ok: bool
    results: tuple[CommandResult, ...] = ()
    teardown_results: tuple[CommandResult, ...] = ()
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "ok": self.ok,
            "error": self.error,
            "results": [result.to_dict() for result in self.results],
            "teardown_results": [result.to_dict() for result in self.teardown_results],
        }
