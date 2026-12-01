"""场景化影子网络的数据模型（SN-1）。"""

from __future__ import annotations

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
    "GuestSpec",
    "IngressRule",
    "Limits",
    "PlannedCommand",
    "RiskConfig",
    "Scenario",
    "ScenarioMeta",
    "Segment",
    "ServiceSpec",
]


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
