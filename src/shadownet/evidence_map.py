"""运行时 flow → 证据（SN-6）。

只映射 `configs/shadownet/runtime_mapping.yaml` 里声明的规则；没有 L7 身份的
flow（纯 IP、无 SNI/Host/DNS）不产证据，但计入 `unmapped_flows`。

证据等级口径：DNS+TCP+应用响应齐全记 E1（真连上了并有响应），只有 DNS 记 E2
（设备确实解析了该域名，但没证明确实连上）。
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Sequence

from src.config import BASELINE_PATH, load_yaml
from src.schema import Evidence, EvidenceLevel
from src.shadownet.capture import Flow
from src.shadownet.model import Scenario

__all__ = [
    "DEFAULT_MAPPING_PATH",
    "RuntimeMapping",
    "RuntimeRule",
    "classify_host",
    "evidence_from_flows",
    "load_mapping",
]

DEFAULT_MAPPING_PATH = Path("configs/shadownet/runtime_mapping.yaml")

_HOST_CLASSES = frozenset({"allowed", "denied", "unknown", "any"})
_SIGNALS = frozenset({"dns", "tcp", "udp", "peer_reply", "http_request"})
_LEVELS = frozenset({"E1", "E2", "E3"})


@dataclass(frozen=True)
class RuntimeRule:
    id: str
    check_code: str
    host_class: str
    require: tuple[str, ...]
    level: str
    confidence: float
    note: str = ""


@dataclass(frozen=True)
class RuntimeMapping:
    version: int
    rules: tuple[RuntimeRule, ...]


def _baseline_codes() -> set[str]:
    data = load_yaml(BASELINE_PATH)
    return {str(item["code"]) for item in data["checks"]}


def load_mapping(path: str | Path = DEFAULT_MAPPING_PATH) -> RuntimeMapping:
    """加载并校验映射；非法配置抛 ValueError（不静默忽略）。"""
    data = load_yaml(Path(path))
    rules_raw = data.get("rules")
    if not isinstance(rules_raw, list) or not rules_raw:
        raise ValueError("runtime_mapping.rules 必须是非空列表")
    codes = _baseline_codes()
    rules: list[RuntimeRule] = []
    seen: set[str] = set()
    for index, item in enumerate(rules_raw):
        if not isinstance(item, dict):
            raise ValueError(f"rules[{index}] 必须是 mapping")
        rule_id = str(item.get("id", "")).strip()
        if not rule_id:
            raise ValueError(f"rules[{index}].id 不能为空")
        if rule_id in seen:
            raise ValueError(f"rules 中 id 重复: {rule_id!r}")
        seen.add(rule_id)
        code = str(item.get("check_code", "")).strip()
        if code not in codes:
            raise ValueError(f"rules[{rule_id}].check_code 不在 baseline: {code!r}")
        host_class = str(item.get("host_class", "")).strip()
        if host_class not in _HOST_CLASSES:
            raise ValueError(f"rules[{rule_id}].host_class 非法: {host_class!r}")
        require_raw = item.get("require")
        if not isinstance(require_raw, list) or not require_raw:
            raise ValueError(f"rules[{rule_id}].require 必须是非空列表")
        require = tuple(str(value).strip() for value in require_raw)
        unknown = [value for value in require if value not in _SIGNALS]
        if unknown:
            raise ValueError(f"rules[{rule_id}].require 含未知信号: {unknown}")
        level = str(item.get("level", "")).strip()
        if level not in _LEVELS:
            raise ValueError(f"rules[{rule_id}].level 非法: {level!r}")
        confidence = item.get("confidence")
        if isinstance(confidence, bool) or not isinstance(confidence, (int, float)):
            raise ValueError(f"rules[{rule_id}].confidence 必须是数值")
        if not 0.0 <= float(confidence) <= 1.0:
            raise ValueError(f"rules[{rule_id}].confidence 必须在 [0,1]")
        rules.append(
            RuntimeRule(
                id=rule_id,
                check_code=code,
                host_class=host_class,
                require=require,
                level=level,
                confidence=float(confidence),
                note=str(item.get("note", "")).strip(),
            )
        )
    return RuntimeMapping(version=int(data.get("version", 1)), rules=tuple(rules))


def classify_host(host: str, scenario: Scenario) -> str:
    """按场景 allow / deny 清单判断 host 属于哪一类。"""
    allowed = {rule.host for rule in scenario.egress_allow}
    denied = {rule.host for rule in scenario.egress_deny}
    if host in allowed:
        return "allowed"
    if host in denied:
        return "denied"
    return "unknown"


def _flow_host(flow: Flow) -> str | None:
    """flow 的可归属身份：SNI > HTTP Host > DNS 查询名。"""
    return flow.tls_sni or flow.http_host or flow.domain


def _source_of(flow: Flow) -> str:
    """证据可信度的一部分：域名是直接看到的，还是由 DNS 关联推断的。"""
    if flow.tls_sni:
        return "tls-sni"
    if flow.http_host:
        return "http-host"
    if flow.domain_source == "dns-correlation":
        return "dns-correlation"
    return "dns-query"


def _host_profiles(flows: Sequence[Flow]) -> dict[str, dict[str, Any]]:
    """把 flow 按域名聚合，得到信号集合与首个 flow_id。"""
    profiles: dict[str, dict[str, Any]] = {}
    for flow in flows:
        host = _flow_host(flow)
        if not host:
            continue
        profile = profiles.setdefault(
            host,
            {
                "signals": set(),
                "flow_ids": [],
                "first_flow": flow.flow_id,
                "port": flow.dport,
                "scheme": "https" if flow.dport == 443 else "http",
                "proto": flow.proto,
                "proto": flow.proto,
                "source": _source_of(flow),
            },
        )
        profile["flow_ids"].append(flow.flow_id)
        profile["first_flow"] = min(profile["first_flow"], flow.flow_id)
        if flow.proto == "udp" and 53 in (flow.sport, flow.dport):
            profile["signals"].add("dns")
        elif flow.proto == "udp":
            profile["scheme"] = "udp" if flow.dport != 443 else profile["scheme"]
            profile["scheme"] = "udp" if flow.dport != 443 else profile["scheme"]
            # 非 DNS 的 UDP 出向（NTP/SSDP 等）：域名靠 DNS 关联，端口是真实目的端口
            profile["signals"].add("udp")
            profile["l7_port"] = profile.get("l7_port") or flow.dport
        if flow.proto == "tcp":
            profile["signals"].add("tcp")
            if flow.dport in (80, 443):
                profile["l7_port"] = flow.dport
                profile["scheme"] = "https" if flow.dport == 443 else "http"
                profile["scheme"] = "https" if flow.dport == 443 else "http"
            if flow.response_seen and flow.bytes > 0:
                # 对端有数据回包（TLS 握手也算），但不代表应用层成功
                profile["signals"].add("peer_reply")
            if flow.http_method:
                profile["signals"].add("http_request")
                profile["l7_port"] = flow.dport
                profile["scheme"] = "http"
        if flow.tls_sni:
            profile["l7_port"] = flow.dport
            profile["scheme"] = "https"
        if profile.get("source") != "tls-sni":
            profile["source"] = _source_of(flow)
    return profiles


def evidence_from_flows(
    flows: Sequence[Flow],
    mapping: RuntimeMapping,
    scenario: Scenario,
    *,
    firmware_id: str,
    run_id: str,
    pcap_ref: str | None = None,
) -> tuple[list[Evidence], dict[str, Any]]:
    """按映射规则产出运行时证据；返回 (证据列表, 统计)。"""
    ref_base = pcap_ref or f"materials/shadownet/runs/{run_id}/flows.jsonl"
    profiles = _host_profiles(flows)
    evidence: list[Evidence] = []
    covered: set[tuple[str, str]] = set()
    mapped_hosts: set[str] = set()
    by_code: dict[str, int] = {}

    for host in sorted(profiles, key=lambda item: profiles[item]["first_flow"]):
        profile = profiles[host]
        host_class = classify_host(host, scenario)
        for rule in mapping.rules:
            if rule.host_class not in {"any", host_class}:
                continue
            if not set(rule.require).issubset(profile["signals"]):
                continue
            key = (rule.check_code, host)
            if key in covered:
                continue
            covered.add(key)
            mapped_hosts.add(host)
            sequence = len(evidence) + 1
            evidence.append(
                Evidence(
                    id=f"E-RT-{firmware_id}-{rule.level}-{sequence:03d}",
                    firmware_id=firmware_id,
                    check_code=rule.check_code,
                    level=EvidenceLevel(rule.level),
                    confidence=rule.confidence,
                    raw_ref=f"{ref_base}#flow={profile['first_flow']}",
                    detail=(
                        f"host={host} {profile['scheme']}://{host}:"
                        f"{profile.get('l7_port') or profile['port']} "
                        f"class={host_class} signals={','.join(sorted(profile['signals']))} "
                        f"via={profile.get('source', 'dns-query')} "
                        f"rule={rule.id} flows={len(profile['flow_ids'])}"
                    ),
                )
            )
            by_code[rule.check_code] = by_code.get(rule.check_code, 0) + 1

    unattributed = sum(1 for flow in flows if _flow_host(flow) is None)
    stats = {
        "mapped_flows": sum(
            1 for flow in flows if (_flow_host(flow) or "") in mapped_hosts
        ),
        "unmapped_flows": len(flows) - sum(
            1 for flow in flows if (_flow_host(flow) or "") in mapped_hosts
        ),
        "unattributed_flows": unattributed,
        "evidence": len(evidence),
        "by_code": by_code,
        "hosts": {host: classify_host(host, scenario) for host in profiles},
    }
    return evidence, stats
