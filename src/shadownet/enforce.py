"""策略下发、计数读取与回放评估（SN-7）。

策略落在 **input 链**：stub 的 sink IP 都配在宿主 veth 上，设备流量到宿主即终止，
走不到 forward 链（forward 只对“宿主转发”的包生效，firmae 模式才用得上）。

三类 sink 各有用途，缺一不成立：
- allowed sink（.250）放行，用来证明“该通的真通”；
- denied sink（.251）丢弃，用来证明“该拦的真拦”；
- unknown sink（.252）按场景默认动作（校园 accept / 企业 drop），体现场景差异。
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Sequence

from src import metrics
from src.shadownet.model import CommandPlan, PlannedCommand, Scenario
from src.shadownet.planner import LogicalPlan

__all__ = [
    "COMMENT_ALLOW_DNS",
    "COMMENT_ALLOW_ENDPOINTS",
    "COMMENT_ALLOW_NTP",
    "COMMENT_DENY_DENIED",
    "COMMENT_DENY_UNKNOWN",
    "ReplayObservation",
    "build_policy_commands",
    "evaluate_replay",
    "parse_nft_counters",
    "rollback_commands",
]

COMMENT_ALLOW_DNS = "allow-dns"
COMMENT_ALLOW_ENDPOINTS = "allow-allowed"
COMMENT_ALLOW_NTP = "allow-ntp"
COMMENT_DENY_DENIED = "deny-denied"
COMMENT_DENY_UNKNOWN = "deny-unknown"

_ALLOWED_PORTS = "80,443"


def _rule(
    cid: str,
    *, iface: str, table: str, match: Sequence[str], action: str, comment: str
) -> PlannedCommand:
    argv = ["nft", "add", "rule", "inet", table, "input", "iifname", iface, *match]
    # nft 会把 argv 用空格拼回一条规则再解析，comment 必须是带引号的字符串字面量
    argv += ["counter", action, "comment", f'"{comment}"']
    return PlannedCommand(id=cid, argv=tuple(argv), timeout_s=15)


def build_policy_commands(logical: LogicalPlan) -> list[PlannedCommand]:
    """生成 input 链策略：DNS 必放、allowed 放行、denied/unknown 按场景处理。"""
    if logical.namespace is None:
        raise ValueError("策略下发只用于 stub 模式（firmae 复用真设备网卡，不建 netns）")
    iface = logical.host_iface
    table = logical.nft_table
    unknown_action = "accept" if logical.scenario.egress_default == "allow" else "drop"
    commands = [
        PlannedCommand(
            id="nft-input-chain",
            argv=(
                "nft",
                f"add chain inet {table} input "
                "{ type filter hook input priority -10; policy accept; }",
            ),
            timeout_s=15,
        ),
        _rule(
            "nft-allow-dns",
            iface=iface,
            table=table,
            match=["udp", "dport", "53"],
            action="accept",
            comment=COMMENT_ALLOW_DNS,
        ),
        _rule(
            "nft-allow-allowed",
            iface=iface,
            table=table,
            match=["ip", "daddr", f"{logical.sink_ip}/32", "tcp", "dport", "{ " + _ALLOWED_PORTS + " }"],
            action="accept",
            comment=COMMENT_ALLOW_ENDPOINTS,
        ),
        _rule(
            "nft-allow-ntp",
            iface=iface,
            table=table,
            match=["ip", "daddr", f"{logical.sink_ip}/32", "udp", "dport", "123"],
            action="accept",
            comment=COMMENT_ALLOW_NTP,
        ),
        _rule(
            "nft-deny-denied",
            iface=iface,
            table=table,
            match=["ip", "daddr", f"{logical.deny_sink_ip}/32"],
            action="drop",
            comment=COMMENT_DENY_DENIED,
        ),
        _rule(
            "nft-deny-unknown",
            iface=iface,
            table=table,
            match=["ip", "daddr", f"{logical.unknown_sink_ip}/32"],
            action=unknown_action,
            comment=COMMENT_DENY_UNKNOWN,
        ),
    ]
    return commands


def parse_nft_counters(text: str) -> dict[str, dict[str, int]]:
    """解析 `nft -j list table` 输出，按 rule comment 取 packets/bytes 计数。

    真实输出把 counter 与 comment 都放在 rule.expr 里（不同版本也可能放在 rule 上），
    两处都扫一遍，取第一个命中的。
    """
    payload = json.loads(text)
    counters: dict[str, dict[str, int]] = {}
    for item in payload.get("nftables", []):
        rule = item.get("rule")
        if not isinstance(rule, dict):
            continue
        comment = _find(rule, "comment")
        counter = _find(rule, "counter")
        if not isinstance(comment, str) or not isinstance(counter, dict):
            continue
        counters[comment] = {
            "packets": int(counter.get("packets", 0)),
            "bytes": int(counter.get("bytes", 0)),
        }
    return counters


def _find(rule: dict[str, Any], key: str) -> Any:
    """在 rule 自身与 rule.expr 列表里找 key。"""
    if key in rule:
        return rule[key]
    for expr in rule.get("expr", []) or []:
        if isinstance(expr, dict) and key in expr:
            return expr[key]
    return None


def replay_commands(logical: LogicalPlan, *, rounds: int = 3) -> list[PlannedCommand]:
    """回放：allowed 端点应通、denied 端点应断。返回的命令由 orchestrator 执行。

    stub 在 netns 里回放；firmae 直接对真设备所在 tap 回放，不需要 netns 前缀。
    """
    prefix = ("ip", "netns", "exec", logical.namespace) if logical.namespace else ()
    commands: list[PlannedCommand] = []
    targets = [
        ("allow", rule.host, logical.sink_ip)
        for rule in logical.scenario.egress_allow
        if _is_name(rule.host)
    ] + [
        ("deny", rule.host, logical.deny_sink_ip)
        for rule in logical.scenario.egress_deny
        if _is_name(rule.host)
    ]
    for round_index in range(1, rounds + 1):
        for kind, host, ip in targets:
            commands.append(
                PlannedCommand(
                    id=f"replay-{kind}-{_slug(host)}-r{round_index}",
                    argv=(
                        *prefix,
                        "curl",
                        "-sS",
                        "-o",
                        "/dev/null",
                        "-w",
                        "%{http_code}",
                        "--max-time",
                        "2",
                        "--resolve",
                        f"{host}:80:{ip}",
                        f"http://{host}:80/",
                    ),
                    timeout_s=10,
                )
            )
    return commands


def _is_name(host: str) -> bool:
    return not host.replace(".", "").isdigit()


def _slug(text: str, limit: int = 20) -> str:
    cleaned = "".join(ch if ch.isalnum() or ch in "._-" else "-" for ch in text)
    return cleaned.strip("-._")[:limit] or "host"


def replay_observations(
    commands: Sequence[PlannedCommand], results: Sequence[Any]
) -> list[dict[str, Any]]:
    """把回放命令的 stdout（HTTP 状态码）翻成 expect/blocked 观测。"""
    observations: list[dict[str, Any]] = []
    for command, result in zip(commands, results):
        if not command.id.startswith("replay-"):
            continue
        expect = "allow" if command.id.startswith("replay-allow-") else "deny"
        code = (getattr(result, "stdout", "") or "").strip()[-3:]
        observations.append(
            {
                "host": command.argv[command.argv.index("--resolve") + 1].rsplit(":", 2)[0],
                "expect": expect,
                "code": code,
                "blocked": code != "200",
            }
        )
    return observations


@dataclass(frozen=True)
class ReplayObservation:
    """一次回放结果：应放行的是否真的通、应阻断的是否真的断。"""

    allowed_total: int
    allowed_blocked: int
    denied_total: int
    denied_passed: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed_total": self.allowed_total,
            "allowed_blocked": self.allowed_blocked,
            "denied_total": self.denied_total,
            "denied_passed": self.denied_passed,
            "false_block_rate": metrics.false_block_rate(
                self.allowed_blocked, self.allowed_total
            ),
            "miss_rate": metrics.miss_rate(self.denied_passed, self.denied_total),
        }


def evaluate_replay(observations: Sequence[dict[str, Any]]) -> ReplayObservation:
    """observations: [{"expect": "allow"|"deny", "blocked": bool}, ...]"""
    allowed = [item for item in observations if item.get("expect") == "allow"]
    denied = [item for item in observations if item.get("expect") == "deny"]
    return ReplayObservation(
        allowed_total=len(allowed),
        allowed_blocked=sum(1 for item in allowed if item.get("blocked")),
        denied_total=len(denied),
        denied_passed=sum(1 for item in denied if not item.get("blocked")),
    )


def rollback_commands(table: str) -> list[PlannedCommand]:
    """幂等回滚：删除整张表，重复执行不报错。"""
    script = f"nft delete table inet {table} 2>/dev/null || true"
    return [
        PlannedCommand(
            id="rollback-nft",
            argv=("sh", "-c", script),
            timeout_s=15,
        )
    ]


def plan_with_policy(plan: CommandPlan, logical: LogicalPlan) -> CommandPlan:
    """把策略规则插到 nft 表建好之后、抓包之前。"""
    policy = build_policy_commands(logical)
    commands: list[PlannedCommand] = []
    inserted = False
    for command in plan.commands:
        commands.append(command)
        if command.id == "nft-forward-chain":
            commands.extend(policy)
            inserted = True
    if not inserted:
        raise ValueError("计划里找不到 nft-forward-chain，无法插入策略规则")
    return CommandPlan(
        run_id=plan.run_id,
        commands=tuple(commands),
        teardown=plan.teardown,
        metadata=plan.metadata,
    )


def scenario_endpoints(scenario: Scenario) -> dict[str, list[str]]:
    """场景声明的三类端点，供回放脚本与报告引用。"""
    return {
        "allowed": [rule.host for rule in scenario.egress_allow],
        "denied": [rule.host for rule in scenario.egress_deny],
    }
