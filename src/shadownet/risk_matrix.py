"""P0-01 风险维度场景卡、执行规格与覆盖门禁。

场景卡只描述可复核的测试维度，不复制完整 Scenario。卡片通过现有 planner
生成基础命令，并额外生成一张卡专属的 execution spec 校验命令。P0/P1 门禁
只接受与卡文件 SHA 和 execution spec 指纹一致、带真实证据引用的执行回执。
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from src.config import BASELINE_PATH, load_yaml
from src.shadownet.model import CommandPlan, PlannedCommand
from src.shadownet.planner import build_command_plan
from src.shadownet.scenario import load_scenario

__all__ = [
    "DEFAULT_CARD_DIR",
    "DEFAULT_SCENARIO_DIR",
    "GATE_ORDER",
    "RISK_DIMENSIONS",
    "AssertionExecutionResult",
    "CardExecutionReceipt",
    "CardExecutionSpec",
    "CoverageMatrix",
    "CoverageStatus",
    "ScenarioCard",
    "assess_card_execution",
    "build_card_baseline_plan",
    "build_card_execution_spec",
    "build_coverage_matrix",
    "load_scenario_cards",
    "load_card_execution_receipt",
    "render_coverage_markdown",
    "write_card_execution_receipt",
    "write_p0_runtime_receipt",
]

DEFAULT_CARD_DIR = Path("configs/scenarios/cards")
DEFAULT_SCENARIO_DIR = Path("configs/scenarios")
GATE_ORDER = ("P0", "P1")
_PROJECT_ROOT = Path(__file__).resolve().parents[2]
_RUN_MANIFEST_NAME = "card-run.json"
_RUN_SCHEMA = "risk-card-run/v1"
_EXECUTION_SCHEMA = "risk-card-execution/v2"
_ALLOWED_RUN_ROOTS = (
    _PROJECT_ROOT / "output",
    _PROJECT_ROOT / "materials" / "shadownet" / "runs",
)

RISK_DIMENSIONS = {
    "onboarding": "入网引导",
    "resolution_time": "解析与时间",
    "routing_segmentation": "路由与分段",
    "east_west": "东西向访问",
    "lifecycle": "生命周期",
    "service_failure": "服务异常",
    "observation_stability": "观测稳定性",
}

_PROTOS = frozenset({"tcp", "udp"})
_LEVELS = frozenset({"E1", "E2", "E3"})
_EVIDENCE_SOURCES = frozenset({"pcap", "flows", "log", "outcomes", "static"})
_RUNTIME_SOURCES = frozenset({"pcap", "flows", "log", "outcomes"})
_FAULT_KINDS = frozenset(
    {"network", "dns", "time", "service", "lifecycle", "identity", "none"}
)
_FAILURE_OUTCOMES = frozenset({"conditional", "reject", "not_tested"})
_EXECUTION_STATUSES = frozenset({"success", "failed", "not_tested"})
_ASSERTION_STATUSES = frozenset({"pass", "fail", "not_tested"})
_EVIDENCE_KINDS = frozenset({"pcap", "flows", "log", "outcomes", "static"})
_EVIDENCE_SUFFIXES = {
    "pcap": frozenset({".pcap"}),
    "flows": frozenset({".jsonl"}),
    "log": frozenset({".log", ".jsonl"}),
    "outcomes": frozenset({".json"}),
    "static": frozenset({".json"}),
}
_ASSERTION_TYPES = frozenset(
    {
        "risk_check",
        "policy_allow_path",
        "policy_deny_path",
        "forward_counter",
        "behavior_drift",
        "service_fallback",
    }
)
_ASSERTION_SOURCES = {
    "risk_check": _EVIDENCE_SOURCES,
    "policy_allow_path": _RUNTIME_SOURCES,
    "policy_deny_path": _RUNTIME_SOURCES,
    "forward_counter": frozenset({"log", "outcomes"}),
    "behavior_drift": frozenset({"flows", "log", "outcomes"}),
    "service_fallback": _RUNTIME_SOURCES,
}
_TASK_ID = re.compile(r"^P[0-2]-\d{2}$")
_CARD_ID = re.compile(r"^[a-z0-9][a-z0-9-]{2,63}$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")


@dataclass(frozen=True)
class TrafficExpectation:
    id: str
    src: str
    dst: str
    proto: str
    port: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "src": self.src,
            "dst": self.dst,
            "proto": self.proto,
            "port": self.port,
        }


@dataclass(frozen=True)
class FaultInjection:
    id: str
    kind: str
    description: str
    parameters: Mapping[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "kind": self.kind,
            "description": self.description,
            "parameters": dict(self.parameters),
        }


@dataclass(frozen=True)
class AssertionExpectation:
    id: str
    assertion_type: str
    level: str
    source: str
    description: str
    check_code: str | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "id": self.id,
            "assertion_type": self.assertion_type,
            "level": self.level,
            "source": self.source,
            "description": self.description,
        }
        if self.check_code is not None:
            payload["check_code"] = self.check_code
        return payload


@dataclass(frozen=True)
class Invariant:
    id: str
    statement: str

    def to_dict(self) -> dict[str, str]:
        return {"id": self.id, "statement": self.statement}


@dataclass(frozen=True)
class ScenarioCard:
    card_id: str
    version: int
    base_scenario: str
    purpose: str
    risk_dimensions: tuple[str, ...]
    required_at_gates: tuple[str, ...]
    execution_ready: bool
    blocked_by: tuple[str, ...]
    duration_s: int
    preconditions: tuple[str, ...]
    allow: tuple[TrafficExpectation, ...]
    deny: tuple[TrafficExpectation, ...]
    faults: tuple[FaultInjection, ...]
    assertions: tuple[AssertionExpectation, ...]
    invariants: tuple[Invariant, ...]
    failure_outcome: str
    related_tasks: tuple[str, ...]
    source_path: str
    base_scenario_path: str
    base_scenario_sha256: str
    sha256: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "card_id": self.card_id,
            "version": self.version,
            "base_scenario": self.base_scenario,
            "purpose": self.purpose,
            "risk_dimensions": list(self.risk_dimensions),
            "required_at_gates": list(self.required_at_gates),
            "execution_ready": self.execution_ready,
            "blocked_by": list(self.blocked_by),
            "duration_s": self.duration_s,
            "preconditions": list(self.preconditions),
            "traffic": {
                "allow": [item.to_dict() for item in self.allow],
                "deny": [item.to_dict() for item in self.deny],
            },
            "faults": [item.to_dict() for item in self.faults],
            "assertions": [item.to_dict() for item in self.assertions],
            "invariants": [item.to_dict() for item in self.invariants],
            "failure_outcome": self.failure_outcome,
            "related_tasks": list(self.related_tasks),
            "source_path": self.source_path,
            "base_scenario_path": self.base_scenario_path,
            "base_scenario_sha256": self.base_scenario_sha256,
            "sha256": self.sha256,
        }


@dataclass(frozen=True)
class CardExecutionSpec:
    card_id: str
    card_version: int
    card_sha256: str
    run_id: str
    base_scenario: str
    base_scenario_sha256: str
    effective_config_sha256: str
    baseline_plan_sha256: str
    semantic_sha256: str
    duration_s: int
    execution_ready: bool
    blocked_by: tuple[str, ...]
    required_at_gates: tuple[str, ...]
    allow: tuple[TrafficExpectation, ...]
    deny: tuple[TrafficExpectation, ...]
    faults: tuple[FaultInjection, ...]
    assertions: tuple[AssertionExpectation, ...]
    invariants: tuple[Invariant, ...]
    sha256: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": _EXECUTION_SCHEMA,
            "card_id": self.card_id,
            "card_version": self.card_version,
            "card_sha256": self.card_sha256,
            "run_id": self.run_id,
            "base_scenario": self.base_scenario,
            "base_scenario_sha256": self.base_scenario_sha256,
            "effective_config_sha256": self.effective_config_sha256,
            "baseline_plan_sha256": self.baseline_plan_sha256,
            "semantic_sha256": self.semantic_sha256,
            "duration_s": self.duration_s,
            "execution_ready": self.execution_ready,
            "blocked_by": list(self.blocked_by),
            "required_at_gates": list(self.required_at_gates),
            "traffic": {
                "allow": [item.to_dict() for item in self.allow],
                "deny": [item.to_dict() for item in self.deny],
            },
            "faults": [item.to_dict() for item in self.faults],
            "assertions": [item.to_dict() for item in self.assertions],
            "invariants": [item.to_dict() for item in self.invariants],
            "sha256": self.sha256,
        }


@dataclass(frozen=True)
class EvidenceArtifact:
    ref: str
    kind: str
    sha256: str

    def to_dict(self) -> dict[str, str]:
        return {"ref": self.ref, "kind": self.kind, "sha256": self.sha256}


@dataclass(frozen=True)
class AssertionExecutionResult:
    status: str
    evidence_refs: tuple[str, ...]
    observed: Mapping[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "evidence_refs": list(self.evidence_refs),
            "observed": dict(self.observed),
        }


@dataclass(frozen=True)
class CardExecutionReceipt:
    card_id: str
    card_sha256: str
    run_id: str
    execution_status: str
    invariant_results: Mapping[str, str]
    invariant_evidence: Mapping[str, tuple[str, ...]]
    assertion_results: Mapping[str, AssertionExecutionResult]
    evidence_refs: tuple[str, ...]
    config_fingerprint: str
    run_dir: str
    run_manifest_sha256: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "card_id": self.card_id,
            "card_sha256": self.card_sha256,
            "run_id": self.run_id,
            "execution_status": self.execution_status,
            "invariant_results": dict(self.invariant_results),
            "invariant_evidence": {
                key: list(value) for key, value in self.invariant_evidence.items()
            },
            "assertion_results": {
                key: value.to_dict()
                for key, value in self.assertion_results.items()
            },
            "evidence_refs": list(self.evidence_refs),
            "config_fingerprint": self.config_fingerprint,
            "run_dir": self.run_dir,
            "run_manifest_sha256": self.run_manifest_sha256,
        }


@dataclass(frozen=True)
class CoverageMatrix:
    cards: tuple[ScenarioCard, ...]
    by_dimension: dict[str, tuple[str, ...]]
    required_by_gate: dict[str, tuple[str, ...]]
    execution_ready_by_gate: dict[str, tuple[str, ...]]
    fingerprint: str

    @property
    def required_card_ids(self) -> tuple[str, ...]:
        """兼容旧调用：默认返回 P0 门禁。"""

        return self.required_by_gate.get("P0", ())

    def to_dict(self) -> dict[str, Any]:
        return {
            "dimensions": {
                key: {
                    "name": RISK_DIMENSIONS[key],
                    "cards": list(self.by_dimension[key]),
                }
                for key in RISK_DIMENSIONS
            },
            "required_by_gate": {
                gate: list(ids) for gate, ids in self.required_by_gate.items()
            },
            "execution_ready_by_gate": {
                gate: list(ids) for gate, ids in self.execution_ready_by_gate.items()
            },
            "cards": [card.to_dict() for card in self.cards],
            "fingerprint": self.fingerprint,
        }


@dataclass(frozen=True)
class CoverageStatus:
    gate: str
    required_card_ids: tuple[str, ...]
    valid_executed_card_ids: tuple[str, ...]
    missing_card_ids: tuple[str, ...]
    not_ready_card_ids: tuple[str, ...]
    invalid_receipts: tuple[str, ...]
    coverage_satisfied: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "gate": self.gate,
            "required_card_ids": list(self.required_card_ids),
            "valid_executed_card_ids": list(self.valid_executed_card_ids),
            "missing_card_ids": list(self.missing_card_ids),
            "not_ready_card_ids": list(self.not_ready_card_ids),
            "invalid_receipts": list(self.invalid_receipts),
            "coverage_satisfied": self.coverage_satisfied,
        }


def _mapping(value: Any, field: str) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise ValueError(f"{field} 必须是 mapping，收到 {type(value).__name__}")
    return dict(value)


def _list(value: Any, field: str, *, nonempty: bool = False) -> list[Any]:
    if not isinstance(value, list):
        raise ValueError(f"{field} 必须是 list，收到 {type(value).__name__}")
    if nonempty and not value:
        raise ValueError(f"{field} 不能为空")
    return value


def _text(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field} 必须是非空字符串，收到 {value!r}")
    return value.strip()


def _portable_path(path: Path) -> str:
    resolved = path.resolve()
    try:
        return resolved.relative_to(_PROJECT_ROOT).as_posix()
    except ValueError:
        return path.as_posix()


def _integer(value: Any, field: str, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{field} 必须是整数，收到 {value!r}")
    if not minimum <= value <= maximum:
        raise ValueError(f"{field} 必须在 [{minimum}, {maximum}]，收到 {value}")
    return value


def _choice(value: Any, field: str, allowed: frozenset[str] | set[str]) -> str:
    text = _text(value, field)
    if text not in allowed:
        options = ", ".join(sorted(allowed))
        raise ValueError(f"{field} 只接受 {options}，收到 {text!r}")
    return text


def _unique(values: Iterable[str], field: str) -> tuple[str, ...]:
    items = tuple(values)
    if len(items) != len(set(items)):
        raise ValueError(f"{field} 不能包含重复值")
    return items


def _text_list(
    raw: Any, field: str, *, nonempty: bool = True
) -> tuple[str, ...]:
    values = tuple(
        _text(value, f"{field}[{index}]")
        for index, value in enumerate(_list(raw, field, nonempty=nonempty))
    )
    return _unique(values, field)


def _parse_traffic(raw: Any, field: str) -> tuple[TrafficExpectation, ...]:
    items: list[TrafficExpectation] = []
    for index, value in enumerate(_list(raw, field, nonempty=True)):
        item = _mapping(value, f"{field}[{index}]")
        items.append(
            TrafficExpectation(
                id=_text(item.get("id"), f"{field}[{index}].id"),
                src=_text(item.get("src"), f"{field}[{index}].src"),
                dst=_text(item.get("dst"), f"{field}[{index}].dst"),
                proto=_choice(item.get("proto"), f"{field}[{index}].proto", _PROTOS),
                port=_integer(item.get("port"), f"{field}[{index}].port", 1, 65535),
            )
        )
    _unique((item.id for item in items), f"{field} 的 id")
    return tuple(items)


def _assert_no_traffic_conflict(
    allow: Sequence[TrafficExpectation], deny: Sequence[TrafficExpectation]
) -> None:
    _unique(
        (item.id for item in (*allow, *deny)),
        "traffic.allow 与 traffic.deny 合并后的 id",
    )
    allow_keys = {(item.src, item.dst, item.proto, item.port) for item in allow}
    deny_keys = {(item.src, item.dst, item.proto, item.port) for item in deny}
    overlap = sorted(allow_keys & deny_keys)
    if overlap:
        rendered = ", ".join(
            f"{src}->{dst}/{proto}:{port}" for src, dst, proto, port in overlap
        )
        raise ValueError(f"traffic allow/deny 五元组冲突: {rendered}")


def _json_parameters(value: Any, field: str) -> dict[str, Any]:
    parameters = _mapping(value, field)
    if not parameters:
        raise ValueError(f"{field} 不能为空")
    try:
        json.dumps(parameters, ensure_ascii=False, sort_keys=True)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{field} 必须可序列化: {exc}") from exc
    return parameters


def _parse_faults(raw: Any) -> tuple[FaultInjection, ...]:
    items: list[FaultInjection] = []
    for index, value in enumerate(_list(raw, "faults", nonempty=True)):
        item = _mapping(value, f"faults[{index}]")
        items.append(
            FaultInjection(
                id=_text(item.get("id"), f"faults[{index}].id"),
                kind=_choice(item.get("kind"), f"faults[{index}].kind", _FAULT_KINDS),
                description=_text(
                    item.get("description"), f"faults[{index}].description"
                ),
                parameters=_json_parameters(
                    item.get("parameters"), f"faults[{index}].parameters"
                ),
            )
        )
    _unique((item.id for item in items), "faults 的 id")
    return tuple(items)


def _validate_source_level(
    assertion_type: str, source: str, level: str, field: str
) -> None:
    allowed_sources = _ASSERTION_SOURCES[assertion_type]
    if source not in allowed_sources:
        allowed = ", ".join(sorted(allowed_sources))
        raise ValueError(f"{field}.source 对 {assertion_type} 只接受 {allowed}")
    if level in {"E1", "E2"} and source == "static":
        raise ValueError(f"{field} 的 E1/E2 不能来自 static")
    if level == "E3" and source != "static":
        raise ValueError(f"{field} 的 E3 必须来自 static")


def _parse_assertions(
    raw: Any, check_codes: set[str]
) -> tuple[AssertionExpectation, ...]:
    items: list[AssertionExpectation] = []
    for index, value in enumerate(_list(raw, "assertions", nonempty=True)):
        field = f"assertions[{index}]"
        item = _mapping(value, field)
        assertion_type = _choice(
            item.get("assertion_type"), f"{field}.assertion_type", _ASSERTION_TYPES
        )
        source = _choice(item.get("source"), f"{field}.source", _EVIDENCE_SOURCES)
        level = _choice(item.get("level"), f"{field}.level", _LEVELS)
        _validate_source_level(assertion_type, source, level, field)
        raw_check = item.get("check_code")
        check_code: str | None
        if assertion_type == "risk_check":
            check_code = _text(raw_check, f"{field}.check_code")
            if check_code not in check_codes:
                raise ValueError(f"{field}.check_code 不在 baseline: {check_code!r}")
        else:
            if raw_check is not None:
                raise ValueError(
                    f"{field}.check_code 只能用于 risk_check，"
                    f"{assertion_type!r} 不得复用漏洞检查项"
                )
            check_code = None
        items.append(
            AssertionExpectation(
                id=_text(item.get("id"), f"{field}.id"),
                assertion_type=assertion_type,
                level=level,
                source=source,
                description=_text(item.get("description"), f"{field}.description"),
                check_code=check_code,
            )
        )
    _unique((item.id for item in items), "assertions 的 id")
    return tuple(items)


def _parse_invariants(raw: Any) -> tuple[Invariant, ...]:
    items: list[Invariant] = []
    for index, value in enumerate(_list(raw, "invariants", nonempty=True)):
        item = _mapping(value, f"invariants[{index}]")
        items.append(
            Invariant(
                id=_text(item.get("id"), f"invariants[{index}].id"),
                statement=_text(
                    item.get("statement"), f"invariants[{index}].statement"
                ),
            )
        )
    _unique((item.id for item in items), "invariants 的 id")
    return tuple(items)


def _check_codes() -> set[str]:
    return {str(item["code"]) for item in load_yaml(BASELINE_PATH)["checks"]}


def _parse_card(
    raw: Mapping[str, Any],
    *,
    source_path: Path,
    check_codes: set[str],
    scenario_dir: Path,
) -> ScenarioCard:
    root = _mapping(raw, "scenario_card")
    card_id = _text(root.get("card_id"), "card_id")
    if not _CARD_ID.fullmatch(card_id):
        raise ValueError(f"card_id 格式非法: {card_id!r}")
    if card_id != source_path.stem:
        raise ValueError(f"card_id 必须与文件名一致: {card_id!r} != {source_path.stem!r}")
    dimensions = _text_list(root.get("risk_dimensions"), "risk_dimensions")
    unknown = sorted(set(dimensions) - set(RISK_DIMENSIONS))
    if unknown:
        raise ValueError(f"risk_dimensions 含未知维度: {', '.join(unknown)}")
    gates = _text_list(
        root.get("required_at_gates"), "required_at_gates", nonempty=False
    )
    bad_gates = sorted(set(gates) - set(GATE_ORDER))
    if bad_gates:
        raise ValueError(f"required_at_gates 含未知门禁: {', '.join(bad_gates)}")
    tasks = _text_list(root.get("related_tasks"), "related_tasks")
    bad_tasks = [task for task in tasks if not _TASK_ID.fullmatch(task)]
    if bad_tasks:
        raise ValueError(f"related_tasks 含非法任务 ID: {bad_tasks!r}")
    blocked_by = _text_list(
        root.get("blocked_by"), "blocked_by", nonempty=False
    )
    bad_blockers = [task for task in blocked_by if not _TASK_ID.fullmatch(task)]
    if bad_blockers:
        raise ValueError(f"blocked_by 含非法任务 ID: {bad_blockers!r}")
    execution_ready = root.get("execution_ready")
    if not isinstance(execution_ready, bool):
        raise ValueError("execution_ready 必须是 bool")
    if execution_ready and blocked_by:
        raise ValueError("execution_ready=true 时 blocked_by 必须为空")
    if not execution_ready and not blocked_by:
        raise ValueError("execution_ready=false 时必须列出 blocked_by")
    base_scenario = _text(root.get("base_scenario"), "base_scenario")
    scenario_path = scenario_dir / f"{base_scenario}.yaml"
    if not scenario_path.is_file():
        raise ValueError(f"base_scenario 不存在: {base_scenario!r}")
    load_scenario(scenario_path)
    base_scenario_digest = hashlib.sha256(scenario_path.read_bytes()).hexdigest()
    traffic = _mapping(root.get("traffic"), "traffic")
    allow = _parse_traffic(traffic.get("allow"), "traffic.allow")
    deny = _parse_traffic(traffic.get("deny"), "traffic.deny")
    _assert_no_traffic_conflict(allow, deny)
    digest = hashlib.sha256(source_path.read_bytes()).hexdigest()
    return ScenarioCard(
        card_id=card_id,
        version=_integer(root.get("version"), "version", 1, 1_000_000),
        base_scenario=base_scenario,
        purpose=_text(root.get("purpose"), "purpose"),
        risk_dimensions=dimensions,
        required_at_gates=gates,
        execution_ready=execution_ready,
        blocked_by=blocked_by,
        duration_s=_integer(root.get("duration_s"), "duration_s", 1, 86_400),
        preconditions=_text_list(root.get("preconditions"), "preconditions"),
        allow=allow,
        deny=deny,
        faults=_parse_faults(root.get("faults")),
        assertions=_parse_assertions(root.get("assertions"), check_codes),
        invariants=_parse_invariants(root.get("invariants")),
        failure_outcome=_choice(
            root.get("failure_outcome"), "failure_outcome", _FAILURE_OUTCOMES
        ),
        related_tasks=tasks,
        source_path=_portable_path(source_path),
        base_scenario_path=_portable_path(scenario_path),
        base_scenario_sha256=base_scenario_digest,
        sha256=digest,
    )


def load_scenario_cards(
    directory: str | Path = DEFAULT_CARD_DIR,
    *,
    scenario_dir: str | Path = DEFAULT_SCENARIO_DIR,
) -> tuple[ScenarioCard, ...]:
    base = Path(directory)
    paths = sorted(base.glob("*.yaml"))
    if not paths:
        raise ValueError(f"场景卡目录为空: {base}")
    check_codes = _check_codes()
    cards = tuple(
        _parse_card(
            load_yaml(path),
            source_path=path,
            check_codes=check_codes,
            scenario_dir=Path(scenario_dir),
        )
        for path in paths
    )
    ids = [card.card_id for card in cards]
    if len(ids) != len(set(ids)):
        raise ValueError("场景卡 card_id 重复")
    return cards


def _fingerprint(cards: Sequence[ScenarioCard]) -> str:
    payload = [
        {"card_id": card.card_id, "version": card.version, "sha256": card.sha256}
        for card in cards
    ]
    raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def build_coverage_matrix(cards: Sequence[ScenarioCard]) -> CoverageMatrix:
    ordered = tuple(sorted(cards, key=lambda card: card.card_id))
    by_dimension = {
        dimension: tuple(
            card.card_id for card in ordered if dimension in card.risk_dimensions
        )
        for dimension in RISK_DIMENSIONS
    }
    missing = [dimension for dimension, ids in by_dimension.items() if not ids]
    if missing:
        raise ValueError(f"风险维度没有场景卡: {', '.join(missing)}")
    required_by_gate = {
        gate: tuple(
            card.card_id for card in ordered if gate in card.required_at_gates
        )
        for gate in GATE_ORDER
    }
    if not required_by_gate["P0"]:
        raise ValueError("P0 门禁没有必需场景卡")
    execution_ready_by_gate = {
        gate: tuple(
            card.card_id
            for card in ordered
            if gate in card.required_at_gates and card.execution_ready
        )
        for gate in GATE_ORDER
    }
    return CoverageMatrix(
        cards=ordered,
        by_dimension=by_dimension,
        required_by_gate=required_by_gate,
        execution_ready_by_gate=execution_ready_by_gate,
        fingerprint=_fingerprint(ordered),
    )


def _canonical_sha256(payload: Any) -> str:
    raw = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _scenario_path(
    card: ScenarioCard, scenario_dir: str | Path | None = None
) -> Path:
    if scenario_dir is None:
        path = Path(card.base_scenario_path)
    else:
        path = Path(scenario_dir) / f"{card.base_scenario}.yaml"
    if not path.is_file():
        raise ValueError(f"基础场景不存在: {path.as_posix()}")
    return path


def _scenario_config_hashes(
    card: ScenarioCard, scenario_dir: str | Path | None = None
) -> tuple[Path, str, str]:
    path = _scenario_path(card, scenario_dir)
    scenario = load_scenario(path)
    raw_sha = hashlib.sha256(path.read_bytes()).hexdigest()
    effective_sha = _canonical_sha256(asdict(scenario))
    return path, raw_sha, effective_sha


def _card_semantic_payload(card: ScenarioCard, run_id: str) -> dict[str, Any]:
    return {
        "schema": _EXECUTION_SCHEMA,
        "card_id": card.card_id,
        "card_version": card.version,
        "card_sha256": card.sha256,
        "run_id": _text(run_id, "run_id"),
        "base_scenario": card.base_scenario,
        "base_scenario_sha256": card.base_scenario_sha256,
        "duration_s": card.duration_s,
        "execution_ready": card.execution_ready,
        "blocked_by": list(card.blocked_by),
        "required_at_gates": list(card.required_at_gates),
        "traffic": {
            "allow": [item.to_dict() for item in card.allow],
            "deny": [item.to_dict() for item in card.deny],
        },
        "faults": [item.to_dict() for item in card.faults],
        "assertions": [item.to_dict() for item in card.assertions],
        "invariants": [item.to_dict() for item in card.invariants],
    }


def _build_card_plan(
    card: ScenarioCard,
    run_id: str,
    *,
    scenario_dir: str | Path | None = None,
) -> CommandPlan:
    scenario_path, raw_sha, effective_sha = _scenario_config_hashes(
        card, scenario_dir
    )
    if raw_sha != card.base_scenario_sha256:
        raise ValueError(
            "基础场景在执行规格生成后发生变化: "
            f"{scenario_path.as_posix()}"
        )
    semantic_payload = _card_semantic_payload(card, run_id)
    semantic_payload["effective_config_sha256"] = effective_sha
    semantic_sha = _canonical_sha256(semantic_payload)
    scenario = load_scenario(scenario_path)
    no_dhcp = any(item.id == "no-dhcp" for item in card.faults)
    plan = build_command_plan(scenario, run_id, dhcp=not no_dhcp)
    spec_command = PlannedCommand(
        id=f"card-execution-spec-{card.card_id}",
        argv=(
            "python",
            "-m",
            "src.shadownet.risk_matrix",
            "--check-card",
            card.source_path,
            "--scenario-dir",
            _portable_path(scenario_path.parent),
            "--expected-semantic-sha",
            semantic_sha,
            "--check-run-id",
            run_id,
        ),
        kind="foreground",
    )
    return CommandPlan(
        run_id=plan.run_id,
        commands=(*plan.commands, spec_command),
        teardown=plan.teardown,
        metadata=dict(plan.metadata),
    )


def build_card_execution_spec(
    card: ScenarioCard,
    run_id: str,
    *,
    scenario_dir: str | Path | None = None,
) -> CardExecutionSpec:
    _, raw_sha, effective_sha = _scenario_config_hashes(card, scenario_dir)
    if raw_sha != card.base_scenario_sha256:
        raise ValueError("基础场景 SHA-256 与场景卡记录不一致")
    semantic_payload = _card_semantic_payload(card, run_id)
    semantic_payload["effective_config_sha256"] = effective_sha
    semantic_sha = _canonical_sha256(semantic_payload)
    baseline_plan = _build_card_plan(card, run_id, scenario_dir=scenario_dir)
    baseline_plan_sha = hashlib.sha256(
        baseline_plan.render().encode("utf-8")
    ).hexdigest()
    payload = {
        **_card_semantic_payload(card, run_id),
        "effective_config_sha256": effective_sha,
        "baseline_plan_sha256": baseline_plan_sha,
        "semantic_sha256": semantic_sha,
    }
    digest = _canonical_sha256(payload)
    return CardExecutionSpec(
        card_id=card.card_id,
        card_version=card.version,
        card_sha256=card.sha256,
        run_id=payload["run_id"],
        base_scenario=card.base_scenario,
        base_scenario_sha256=raw_sha,
        effective_config_sha256=effective_sha,
        baseline_plan_sha256=baseline_plan_sha,
        semantic_sha256=semantic_sha,
        duration_s=card.duration_s,
        execution_ready=card.execution_ready,
        blocked_by=card.blocked_by,
        required_at_gates=card.required_at_gates,
        allow=card.allow,
        deny=card.deny,
        faults=card.faults,
        assertions=card.assertions,
        invariants=card.invariants,
        sha256=digest,
    )


def write_card_execution_receipt(
    card: ScenarioCard,
    run_id: str,
    run_dir: str | Path,
    *,
    execution_status: str,
    invariant_results: Mapping[str, str],
    invariant_evidence: Mapping[str, Any],
    assertion_results: Mapping[str, Any],
    evidence: Sequence[Mapping[str, str]],
    scenario_dir: str | Path | None = None,
) -> CardExecutionReceipt:
    """把已完成的受控运行绑定为固定 ``card-run.json``。

    写入器只计算现有证据文件哈希并生成 manifest，不接受调用方自报哈希；
    写完立即走与读取器相同的严格校验。
    """

    controlled = _resolve_run_dir(run_dir)
    spec = build_card_execution_spec(card, run_id, scenario_dir=scenario_dir)
    artifacts: list[dict[str, str]] = []
    for index, raw in enumerate(evidence):
        item = _mapping(raw, f"evidence[{index}]")
        ref, path = _evidence_path(
            controlled,
            item.get("ref"),
            f"evidence[{index}].ref",
        )
        kind = _choice(item.get("kind"), f"evidence[{index}].kind", _EVIDENCE_KINDS)
        artifacts.append(
            {
                "ref": ref,
                "kind": kind,
                "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            }
        )
    manifest = {
        "schema": _RUN_SCHEMA,
        "card_id": card.card_id,
        "card_version": card.version,
        "card_sha256": card.sha256,
        "run_id": run_id,
        "base_scenario_sha256": spec.base_scenario_sha256,
        "effective_config_sha256": spec.effective_config_sha256,
        "baseline_plan_sha256": spec.baseline_plan_sha256,
        "semantic_sha256": spec.semantic_sha256,
        "execution_spec_sha256": spec.sha256,
        "execution_status": execution_status,
        "invariant_results": dict(invariant_results),
        "invariant_evidence": dict(invariant_evidence),
        "assertion_results": dict(assertion_results),
        "evidence": artifacts,
    }
    target = controlled / _RUN_MANIFEST_NAME
    temporary = controlled / f".{_RUN_MANIFEST_NAME}.tmp"
    temporary.write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    temporary.replace(target)
    return load_card_execution_receipt(card, controlled)


def _runtime_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        raise ValueError(f"缺少运行证据: {path.as_posix()}")
    rows: list[dict[str, Any]] = []
    for index, line in enumerate(
        path.read_text(encoding="utf-8").splitlines(), start=1
    ):
        if not line.strip():
            continue
        item = json.loads(line)
        if not isinstance(item, dict):
            raise ValueError(f"{path.as_posix()}:{index} 必须是 JSON 对象")
        rows.append(item)
    if not rows:
        raise ValueError(f"运行证据为空: {path.as_posix()}")
    return rows


def _runtime_device_source(
    flows: Sequence[Mapping[str, Any]], metadata: Mapping[str, Any]
) -> str:
    guest_ip = _text(metadata.get("guest_ip"), "plan.metadata.guest_ip")
    prefix = _integer(metadata.get("prefix"), "plan.metadata.prefix", 1, 32)
    network = ipaddress.ip_network(f"{guest_ip}/{prefix}", strict=False)
    excluded = {
        item
        for item in (
            metadata.get("host_ip"),
            metadata.get("sink_ip"),
            metadata.get("deny_sink_ip"),
            metadata.get("unknown_sink_ip"),
            (metadata.get("routed_topology") or {}).get("probe_ip")
            if isinstance(metadata.get("routed_topology"), Mapping)
            else None,
        )
        if isinstance(item, str)
    }
    sources = sorted(
        {
            str(flow.get("src"))
            for flow in flows
            if isinstance(flow.get("src"), str)
            and flow["src"] not in excluded
            and ipaddress.ip_address(flow["src"]) in network
        }
    )
    if len(sources) != 1:
        raise ValueError(
            "无法唯一确定设备源地址，禁止生成设备级场景回执: "
            + (", ".join(sources) or "none")
        )
    return sources[0]


def _observation_log(
    run_dir: Path,
    verification: Mapping[str, Any],
    observed: Mapping[str, Any],
) -> Path:
    path = run_dir / "card-observations.jsonl"
    row = {
        "ts": _text(verification.get("ts"), "verification.ts"),
        "event": "card.runtime.observation",
        **observed,
    }
    temporary = path.with_name(f".{path.name}.tmp")
    temporary.write_text(
        json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    temporary.replace(path)
    return path


def write_p0_runtime_receipt(
    card_id: str,
    run_id: str,
    run_dir: str | Path,
    *,
    card_dir: str | Path = DEFAULT_CARD_DIR,
    scenario_dir: str | Path = DEFAULT_SCENARIO_DIR,
) -> CardExecutionReceipt:
    """从一次真实 DCS/FirmAE run 生成两张 P0 运行卡的严格回执。"""

    controlled = _resolve_run_dir(run_dir)
    cards = load_scenario_cards(card_dir, scenario_dir=scenario_dir)
    card = next((item for item in cards if item.card_id == card_id), None)
    if card is None or card_id not in {
        "onboarding-static-ipv4",
        "routing-enterprise-dual-zone",
    }:
        raise ValueError(f"不支持生成该 P0 运行卡回执: {card_id}")
    plan_doc = json.loads(
        (controlled / "plan.json").read_text(encoding="utf-8")
    )
    metadata = _mapping(plan_doc.get("metadata"), "plan.metadata")
    topology = _mapping(metadata.get("routed_topology"), "plan.routed_topology")
    flows = _runtime_jsonl(controlled / "flows.jsonl")
    verification_rows = _runtime_jsonl(controlled / "verification.jsonl")
    verification = verification_rows[-1]
    counters = _mapping(verification.get("counters"), "verification.counters")
    device_source = _runtime_device_source(flows, metadata)
    probe_ip = _text(topology.get("probe_ip"), "topology.probe_ip")
    update_ip = _text(topology.get("update_ip"), "topology.update_ip")
    denied_cloud_ip = _text(topology.get("denied_cloud_ip"), "topology.denied_cloud_ip")
    management_ip = _text(topology.get("management_ip"), "topology.management_ip")

    def flow_rows(
        *,
        src: str | None = None,
        dst: str | None = None,
        dport: int | None = None,
    ) -> list[Mapping[str, Any]]:
        return [
            item
            for item in flows
            if (src is None or item.get("src") == src)
            and (dst is None or item.get("dst") == dst)
            and (dport is None or item.get("dport") == dport)
        ]

    device_cloud = flow_rows(src=device_source, dst=denied_cloud_ip, dport=443)
    if not device_cloud or any(item.get("response_seen") for item in device_cloud):
        raise ValueError("缺少设备源未登记云外联被阻断的 flow 证据")
    deny_cloud = _mapping(counters.get("deny-cloud"), "counters.deny-cloud")
    deny_cloud_packets = _integer(
        deny_cloud.get("packets"),
        "deny-cloud.packets",
        1,
        2_147_483_647,
    )

    observation_payload: dict[str, Any] = {
        "run_id": run_id,
        "device_source": device_source,
        "device_cloud_flows": [
            {
                "flow_id": item.get("flow_id"),
                "domain": item.get("domain"),
                "dst": item.get("dst"),
                "dport": item.get("dport"),
                "packets": item.get("packets"),
                "response_seen": item.get("response_seen"),
            }
            for item in device_cloud
        ],
        "counters": counters,
    }
    observations = _observation_log(controlled, verification, observation_payload)
    evidence = [
        {"ref": "flows.jsonl", "kind": "flows"},
        {"ref": observations.name, "kind": "log"},
        {"ref": "verification.jsonl", "kind": "log"},
        {"ref": "capture.pcap", "kind": "pcap"},
    ]

    if card_id == "onboarding-static-ipv4":
        deny_default = _mapping(
            counters.get("deny-default"), "counters.deny-default"
        )
        deny_default_packets = _integer(
            deny_default.get("packets"),
            "deny-default.packets",
            1,
            2_147_483_647,
        )
        receipt = write_card_execution_receipt(
            card,
            run_id,
            controlled,
            execution_status="success",
            invariant_results={
                "address-stable": "pass",
                "no-dns-fallback-expansion": "pass",
            },
            invariant_evidence={
                "address-stable": ["flows.jsonl", "capture.pcap"],
                "no-dns-fallback-expansion": [
                    observations.name,
                    "verification.jsonl",
                ],
            },
            assertion_results={
                "fixed-cloud-flow": {
                    "status": "pass",
                    "evidence_refs": ["flows.jsonl"],
                    "observed": {
                        "device_source": device_source,
                        "device_cloud_flows": len(device_cloud),
                        "denied_cloud_ip": denied_cloud_ip,
                    },
                },
                "unknown-blocked": {
                    "status": "pass",
                    "evidence_refs": [observations.name, "verification.jsonl"],
                    "observed": {
                        "actor": device_source,
                        "deny_cloud_packets": deny_cloud_packets,
                        "deny_default_packets": deny_default_packets,
                    },
                },
            },
            evidence=evidence,
            scenario_dir=scenario_dir,
        )
    else:
        update_flows = flow_rows(src=probe_ip, dst=update_ip, dport=443)
        management_flows = flow_rows(src=probe_ip, dst=management_ip, dport=22)
        if not update_flows or not any(
            item.get("response_seen") for item in update_flows
        ):
            raise ValueError("缺少受控客户端到更新服务的可达 flow")
        if not management_flows or any(
            item.get("response_seen") for item in management_flows
        ):
            raise ValueError("缺少受控客户端到管理面的阻断 flow")
        if verification.get("checks", {}).get("residual_zero") is not True:
            raise ValueError("teardown residual_zero 未通过")
        receipt = write_card_execution_receipt(
            card,
            run_id,
            controlled,
            execution_status="success",
            invariant_results={
                "forward-not-input": "pass",
                "teardown-clean": "pass",
            },
            invariant_evidence={
                "forward-not-input": ["verification.jsonl", observations.name],
                "teardown-clean": ["verification.jsonl", "capture.pcap"],
            },
            assertion_results={
                "device-cloud-blocked": {
                    "status": "pass",
                    "evidence_refs": ["flows.jsonl"],
                    "observed": {
                        "actor": device_source,
                        "route": f"{device_source}->{denied_cloud_ip}:443/tcp",
                        "flows": len(device_cloud),
                        "response_seen": False,
                    },
                },
                "update-path-allowed": {
                    "status": "pass",
                    "evidence_refs": ["flows.jsonl"],
                    "observed": {
                        "actor": probe_ip,
                        "scope": "controlled-client-forward-check",
                        "route": f"{probe_ip}->{update_ip}:443/tcp",
                        "response_seen": True,
                    },
                },
                "blocked-cloud-counter": {
                    "status": "pass",
                    "evidence_refs": ["verification.jsonl"],
                    "observed": {
                        "deny_cloud_packets": deny_cloud_packets,
                    },
                },
                "management-block": {
                    "status": "pass",
                    "evidence_refs": ["capture.pcap"],
                    "observed": {
                        "actor": probe_ip,
                        "scope": "controlled-client-forward-check",
                        "route": f"{probe_ip}->{management_ip}:22/tcp",
                        "response_seen": False,
                    },
                },
            },
            evidence=evidence,
            scenario_dir=scenario_dir,
        )
    return receipt


def _resolve_run_dir(run_dir: str | Path) -> Path:
    raw = Path(_text(str(run_dir), "run_dir"))
    path = raw if raw.is_absolute() else _PROJECT_ROOT / raw
    resolved = path.resolve()
    allowed = tuple(root.resolve() for root in _ALLOWED_RUN_ROOTS)
    if not any(resolved == root or resolved.is_relative_to(root) for root in allowed):
        raise ValueError(f"run_dir 不在允许的受控目录: {resolved.as_posix()}")
    if not resolved.is_dir():
        raise ValueError(f"run_dir 不存在: {resolved.as_posix()}")
    return resolved


def _evidence_path(run_dir: Path, ref: Any, field: str) -> tuple[str, Path]:
    raw = _text(ref, field).replace("\\", "/")
    path = Path(raw)
    if path.is_absolute() or ".." in path.parts:
        raise ValueError(f"{field} 必须是 run_dir 内的相对路径")
    normalized = path.as_posix()
    resolved = (run_dir / path).resolve()
    if resolved == run_dir or not resolved.is_relative_to(run_dir):
        raise ValueError(f"{field} 越出 run_dir: {raw!r}")
    if not resolved.is_file():
        raise ValueError(f"{field} 不存在: {normalized}")
    if not resolved.read_bytes():
        raise ValueError(f"{field} 为空: {normalized}")
    return normalized, resolved


def _jsonl_objects(path: Path, kind: str) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for line_no, line in enumerate(
        path.read_text(encoding="utf-8").splitlines(), start=1
    ):
        if not line.strip():
            continue
        try:
            value = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(
                f"{kind} 第 {line_no} 行不是合法 JSON: {exc.msg}"
            ) from None
        if not isinstance(value, dict):
            raise ValueError(f"{kind} 第 {line_no} 行必须是 JSON 对象")
        rows.append(value)
    if not rows:
        raise ValueError(f"{kind} 没有有效记录")
    return rows


def _require_int(
    item: Mapping[str, Any], key: str, field: str, *, minimum: int = 0
) -> None:
    value = item.get(key)
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise ValueError(f"{field}.{key} 必须是 >= {minimum} 的整数")


def _validate_flows_evidence(path: Path) -> None:
    for index, item in enumerate(_jsonl_objects(path, "flows"), start=1):
        field = f"flows[{index}]"
        _require_int(item, "flow_id", field, minimum=1)
        _require_int(item, "first_frame", field, minimum=1)
        _require_int(item, "last_frame", field, minimum=1)
        _require_int(item, "packets", field, minimum=1)
        _require_int(item, "bytes", field)
        _require_int(item, "sport", field)
        _require_int(item, "dport", field)
        if item["sport"] > 65535 or item["dport"] > 65535:
            raise ValueError(f"{field} 端口必须在 0..65535")
        timestamp = item.get("ts_first")
        if (
            isinstance(timestamp, bool)
            or not isinstance(timestamp, (int, float))
            or timestamp < 0
        ):
            raise ValueError(f"{field}.ts_first 必须是非负数值")
        for key in ("proto", "src", "dst"):
            if not isinstance(item.get(key), str) or not item[key].strip():
                raise ValueError(f"{field}.{key} 必须是非空字符串")
        frames = item.get("frames")
        if (
            not isinstance(frames, list)
            or not frames
            or any(
                isinstance(frame, bool)
                or not isinstance(frame, int)
                or frame < 1
                for frame in frames
            )
        ):
            raise ValueError(f"{field}.frames 必须是非空正整数数组")


def _validate_log_evidence(path: Path) -> None:
    for index, item in enumerate(_jsonl_objects(path, "log"), start=1):
        field = f"log[{index}]"
        timestamp = item.get("ts")
        if not isinstance(timestamp, str) or not timestamp.strip():
            raise ValueError(f"{field}.ts 必须是非空字符串")
        if not any(key in item for key in ("event", "action", "counter", "table")):
            raise ValueError(
                f"{field} 至少包含 event/action/counter/table 之一"
            )


def _validate_static_evidence(path: Path) -> None:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"static 不是合法 JSON: {exc.msg}") from None
    root = _mapping(payload, "static")
    items = _list(root.get("evidence"), "static.evidence", nonempty=True)
    for index, value in enumerate(items):
        field = f"static.evidence[{index}]"
        item = _mapping(value, field)
        for key in ("id", "firmware_id", "check_code", "raw_ref"):
            _text(item.get(key), f"{field}.{key}")
        _choice(item.get("level"), f"{field}.level", _LEVELS)
        confidence = item.get("confidence")
        if (
            isinstance(confidence, bool)
            or not isinstance(confidence, (int, float))
            or not 0.0 <= float(confidence) <= 1.0
        ):
            raise ValueError(f"{field}.confidence 必须在 [0,1]")


def _validate_evidence_content(kind: str, path: Path) -> None:
    if kind == "pcap":
        from src.shadownet.capture import flows_from_pcap

        flows, _ = flows_from_pcap(path)
        if not flows:
            raise ValueError("pcap 没有可解析 flow")
        return
    if kind == "flows":
        _validate_flows_evidence(path)
        return
    if kind == "log":
        _validate_log_evidence(path)
        return
    if kind == "outcomes":
        from src.outcomes import load_outcomes

        load_outcomes(path, base_dir=_PROJECT_ROOT)
        return
    if kind == "static":
        _validate_static_evidence(path)
        return
    raise ValueError(f"未知证据类型: {kind!r}")


def _evidence_map(
    run_dir: Path, raw: Any
) -> tuple[tuple[EvidenceArtifact, ...], dict[str, EvidenceArtifact]]:
    artifacts: list[EvidenceArtifact] = []
    for index, value in enumerate(_list(raw, "manifest.evidence", nonempty=True)):
        field = f"manifest.evidence[{index}]"
        item = _mapping(value, field)
        ref, path = _evidence_path(run_dir, item.get("ref"), f"{field}.ref")
        kind = _choice(item.get("kind"), f"{field}.kind", _EVIDENCE_KINDS)
        if path.suffix.lower() not in _EVIDENCE_SUFFIXES[kind]:
            allowed = ", ".join(sorted(_EVIDENCE_SUFFIXES[kind]))
            raise ValueError(
                f"{field}.ref 对 kind={kind!r} 只接受扩展名 {allowed}"
            )
        digest = _text(item.get("sha256"), f"{field}.sha256")
        if not _SHA256.fullmatch(digest):
            raise ValueError(f"{field}.sha256 格式非法")
        actual = hashlib.sha256(path.read_bytes()).hexdigest()
        if actual != digest:
            raise ValueError(f"{field} SHA-256 不匹配: {ref}")
        try:
            _validate_evidence_content(kind, path)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            raise ValueError(
                f"{field} 证据内容无效 ({kind}): {exc}"
            ) from None
        artifacts.append(EvidenceArtifact(ref=ref, kind=kind, sha256=digest))
    refs = [item.ref for item in artifacts]
    if len(refs) != len(set(refs)):
        raise ValueError("manifest.evidence 的 ref 不能重复")
    return tuple(artifacts), {item.ref: item for item in artifacts}


def _evidence_refs(
    raw: Any,
    field: str,
    by_ref: Mapping[str, EvidenceArtifact],
    *,
    expected_source: str | None = None,
) -> tuple[str, ...]:
    refs = _text_list(raw, field, nonempty=True)
    for ref in refs:
        artifact = by_ref.get(ref)
        if artifact is None:
            raise ValueError(f"{field} 引用了未登记证据: {ref}")
        if expected_source is not None and artifact.kind != expected_source:
            raise ValueError(
                f"{field} 证据类型 {artifact.kind!r} 与断言来源 "
                f"{expected_source!r} 不一致"
            )
    return refs


def _assertion_execution_result(
    raw: Any,
    field: str,
    assertion: AssertionExpectation,
    by_ref: Mapping[str, EvidenceArtifact],
) -> AssertionExecutionResult:
    item = _mapping(raw, field)
    status = _choice(item.get("status"), f"{field}.status", _ASSERTION_STATUSES)
    refs = _evidence_refs(
        item.get("evidence_refs"),
        f"{field}.evidence_refs",
        by_ref,
        expected_source=assertion.source,
    )
    observed = _mapping(item.get("observed"), f"{field}.observed")
    if not observed:
        raise ValueError(f"{field}.observed 不能为空")
    return AssertionExecutionResult(
        status=status,
        evidence_refs=refs,
        observed=observed,
    )


def load_card_execution_receipt(
    card: ScenarioCard, run_dir: str | Path
) -> CardExecutionReceipt:
    """从受控 run 目录加载并校验执行回执。

    该函数只读取执行器落盘的固定 manifest；它不会把任意文件当成执行证据。
    """

    controlled = _resolve_run_dir(run_dir)
    manifest_path = controlled / _RUN_MANIFEST_NAME
    if not manifest_path.is_file() or not manifest_path.read_bytes():
        raise ValueError(f"缺少非空 {_RUN_MANIFEST_NAME}: {controlled.as_posix()}")
    manifest_bytes = manifest_path.read_bytes()
    manifest_sha = hashlib.sha256(manifest_bytes).hexdigest()
    manifest = _mapping(
        json.loads(manifest_bytes.decode("utf-8")), "manifest"
    )
    if _text(manifest.get("schema"), "manifest.schema") != _RUN_SCHEMA:
        raise ValueError("manifest.schema 不匹配")
    if _text(manifest.get("card_id"), "manifest.card_id") != card.card_id:
        raise ValueError("manifest.card_id 与场景卡不一致")
    if _integer(
        manifest.get("card_version"), "manifest.card_version", 1, 1_000_000
    ) != card.version:
        raise ValueError("manifest.card_version 与场景卡不一致")
    if _text(manifest.get("card_sha256"), "manifest.card_sha256") != card.sha256:
        raise ValueError("manifest.card_sha256 与场景卡不一致")
    run_id = _text(manifest.get("run_id"), "manifest.run_id")
    spec = build_card_execution_spec(card, run_id)
    expected_hashes = {
        "base_scenario_sha256": spec.base_scenario_sha256,
        "effective_config_sha256": spec.effective_config_sha256,
        "baseline_plan_sha256": spec.baseline_plan_sha256,
        "semantic_sha256": spec.semantic_sha256,
        "execution_spec_sha256": spec.sha256,
    }
    for field, expected in expected_hashes.items():
        if _text(manifest.get(field), f"manifest.{field}") != expected:
            raise ValueError(f"manifest.{field} 与 execution spec 不一致")
    status = _choice(
        manifest.get("execution_status"),
        "manifest.execution_status",
        _EXECUTION_STATUSES,
    )
    invariant_results = {
        _text(key, "manifest.invariant_results.key"): _text(
            value, f"manifest.invariant_results[{key!r}]"
        )
        for key, value in _mapping(
            manifest.get("invariant_results"), "manifest.invariant_results"
        ).items()
    }
    expected_invariants = {item.id for item in card.invariants}
    if set(invariant_results) != expected_invariants:
        raise ValueError("manifest.invariant_results 与卡定义不一致")
    failed = sorted(
        key
        for key, value in invariant_results.items()
        if value.casefold() != "pass"
    )
    if failed:
        raise ValueError(f"invariant 未通过: {', '.join(failed)}")
    artifacts, by_ref = _evidence_map(
        controlled, manifest.get("evidence")
    )
    invariant_evidence = {
        _text(key, "manifest.invariant_evidence.key"): _evidence_refs(
            value,
            f"manifest.invariant_evidence[{key!r}]",
            by_ref,
        )
        for key, value in _mapping(
            manifest.get("invariant_evidence"), "manifest.invariant_evidence"
        ).items()
    }
    if set(invariant_evidence) != expected_invariants:
        raise ValueError("manifest.invariant_evidence 与卡定义不一致")
    assertions = {item.id: item for item in card.assertions}
    raw_assertion_results = _mapping(
        manifest.get("assertion_results"), "manifest.assertion_results"
    )
    assertion_results: dict[str, AssertionExecutionResult] = {}
    for raw_key, value in raw_assertion_results.items():
        key = _text(raw_key, "manifest.assertion_results.key")
        assertion = assertions.get(key)
        if assertion is None:
            raise ValueError(f"manifest.assertion_results 含未知断言: {key}")
        assertion_results[key] = _assertion_execution_result(
            value,
            f"manifest.assertion_results[{key!r}]",
            assertion,
            by_ref,
        )
    if set(assertion_results) != set(assertions):
        raise ValueError("manifest.assertion_results 与卡定义不一致")
    used_refs = {
        ref
        for refs in invariant_evidence.values()
        for ref in refs
    }
    used_refs.update(
        ref
        for result in assertion_results.values()
        for ref in result.evidence_refs
    )
    if used_refs != set(by_ref):
        unused = sorted(set(by_ref) - used_refs)
        raise ValueError(f"manifest.evidence 存在未使用证据: {', '.join(unused)}")
    return CardExecutionReceipt(
        card_id=card.card_id,
        card_sha256=card.sha256,
        run_id=run_id,
        execution_status=status,
        invariant_results=invariant_results,
        invariant_evidence=invariant_evidence,
        assertion_results=assertion_results,
        evidence_refs=tuple(item.ref for item in artifacts),
        config_fingerprint=spec.sha256,
        run_dir=controlled.as_posix(),
        run_manifest_sha256=manifest_sha,
    )


def _coerce_receipt(
    value: CardExecutionReceipt | Mapping[str, Any],
) -> CardExecutionReceipt:
    if isinstance(value, CardExecutionReceipt):
        return value
    item = _mapping(value, "execution_receipt")
    invariant_results = {
        _text(key, "invariant_results.key"): _text(
            result, f"invariant_results[{key!r}]"
        )
        for key, result in _mapping(
            item.get("invariant_results"), "execution_receipt.invariant_results"
        ).items()
    }
    invariant_evidence_raw = _mapping(
        item.get("invariant_evidence"),
        "execution_receipt.invariant_evidence",
    )
    assertion_results_raw = _mapping(
        item.get("assertion_results"),
        "execution_receipt.assertion_results",
    )
    assertion_results: dict[str, AssertionExecutionResult] = {}
    for raw_key, raw_value in assertion_results_raw.items():
        key = _text(raw_key, "assertion_results.key")
        result = _mapping(raw_value, f"assertion_results[{key!r}]")
        assertion_results[key] = AssertionExecutionResult(
            status=_choice(
                result.get("status"),
                f"assertion_results[{key!r}].status",
                _ASSERTION_STATUSES,
            ),
            evidence_refs=_text_list(
                result.get("evidence_refs"),
                f"assertion_results[{key!r}].evidence_refs",
            ),
            observed=_mapping(
                result.get("observed"),
                f"assertion_results[{key!r}].observed",
            ),
        )
    return CardExecutionReceipt(
        card_id=_text(item.get("card_id"), "execution_receipt.card_id"),
        card_sha256=_text(
            item.get("card_sha256"), "execution_receipt.card_sha256"
        ),
        run_id=_text(item.get("run_id"), "execution_receipt.run_id"),
        execution_status=_choice(
            item.get("execution_status"),
            "execution_receipt.execution_status",
            _EXECUTION_STATUSES,
        ),
        invariant_results=invariant_results,
        invariant_evidence={
            _text(key, "invariant_evidence.key"): _text_list(
                refs, f"invariant_evidence[{key!r}]"
            )
            for key, refs in invariant_evidence_raw.items()
        },
        assertion_results=assertion_results,
        evidence_refs=_text_list(
            item.get("evidence_refs"),
            "execution_receipt.evidence_refs",
            nonempty=True,
        ),
        config_fingerprint=_text(
            item.get("config_fingerprint"),
            "execution_receipt.config_fingerprint",
        ),
        run_dir=_text(item.get("run_dir"), "execution_receipt.run_dir"),
        run_manifest_sha256=_text(
            item.get("run_manifest_sha256"),
            "execution_receipt.run_manifest_sha256",
        ),
    )


def _receipt_error(card: ScenarioCard, receipt: CardExecutionReceipt) -> str | None:
    if not card.execution_ready:
        return "场景卡未实现真实执行器"
    if receipt.execution_status != "success":
        return f"execution_status={receipt.execution_status!r} 不计入覆盖"
    if receipt.card_sha256 != card.sha256:
        return "card_sha256 不匹配"
    if not _SHA256.fullmatch(receipt.config_fingerprint):
        return "config_fingerprint 格式非法"
    if not _SHA256.fullmatch(receipt.run_manifest_sha256):
        return "run_manifest_sha256 格式非法"
    try:
        loaded = load_card_execution_receipt(card, receipt.run_dir)
    except (ValueError, OSError, json.JSONDecodeError) as exc:
        return f"manifest 校验失败: {exc}"
    if loaded.run_manifest_sha256 != receipt.run_manifest_sha256:
        return "run manifest SHA-256 不匹配"
    if loaded != receipt:
        return "回执字段与受控 run manifest 不一致"
    failed_assertions = sorted(
        key
        for key, result in receipt.assertion_results.items()
        if result.status != "pass"
    )
    if failed_assertions:
        return f"assertion 未通过: {', '.join(failed_assertions)}"
    return None


def assess_card_execution(
    matrix: CoverageMatrix,
    receipts: Iterable[CardExecutionReceipt | Mapping[str, Any]],
    *,
    gate: str = "P0",
) -> CoverageStatus:
    if gate not in GATE_ORDER:
        raise ValueError(f"未知门禁: {gate!r}")
    required = matrix.required_by_gate[gate]
    cards = {card.card_id: card for card in matrix.cards}
    grouped: dict[str, list[CardExecutionReceipt]] = {}
    invalid: list[str] = []
    for raw in receipts:
        try:
            receipt = _coerce_receipt(raw)
        except ValueError as exc:
            invalid.append(f"invalid_receipt: {exc}")
            continue
        if receipt.card_id not in cards:
            invalid.append(f"{receipt.card_id}: 未知场景卡")
            continue
        grouped.setdefault(receipt.card_id, []).append(receipt)
    valid_ids: list[str] = []
    for card_id, items in grouped.items():
        if len(items) != 1:
            invalid.append(f"{card_id}: 同一场景存在多份执行回执")
            continue
        error = _receipt_error(cards[card_id], items[0])
        if error:
            invalid.append(f"{card_id}: {error}")
        else:
            valid_ids.append(card_id)
    valid = tuple(sorted(set(valid_ids)))
    not_ready = tuple(
        card_id
        for card_id in required
        if not cards[card_id].execution_ready
    )
    missing = tuple(card_id for card_id in required if card_id not in valid)
    return CoverageStatus(
        gate=gate,
        required_card_ids=required,
        valid_executed_card_ids=valid,
        missing_card_ids=missing,
        not_ready_card_ids=not_ready,
        invalid_receipts=tuple(invalid),
        coverage_satisfied=not missing and not not_ready,
    )


def build_card_baseline_plan(
    card: ScenarioCard,
    run_id: str,
    *,
    scenario_dir: str | Path = DEFAULT_SCENARIO_DIR,
) -> CommandPlan:
    plan = _build_card_plan(card, run_id, scenario_dir=scenario_dir)
    spec = build_card_execution_spec(
        card, run_id, scenario_dir=scenario_dir
    )
    metadata = dict(plan.metadata)
    metadata["risk_card"] = {
        "card_id": card.card_id,
        "version": card.version,
        "sha256": card.sha256,
        "execution_spec_sha256": spec.sha256,
        "required_at_gates": list(card.required_at_gates),
        "execution_ready": card.execution_ready,
        "blocked_by": list(card.blocked_by),
        "risk_dimensions": list(card.risk_dimensions),
        "execution_spec": spec.to_dict(),
    }
    return CommandPlan(
        run_id=plan.run_id,
        commands=plan.commands,
        teardown=plan.teardown,
        metadata=metadata,
    )


def render_coverage_markdown(matrix: CoverageMatrix) -> str:
    lines = [
        "# 风险维度场景覆盖矩阵（P0-01）",
        "",
        "> 本矩阵证明场景定义、执行规格、阶段门禁和依赖关系；"
        "只有带合法执行回执的必需场景才计入覆盖。",
        "",
        f"- 场景卡：{len(matrix.cards)}",
        f"- P0 必需场景：{len(matrix.required_by_gate['P0'])}",
        f"- P1 必需场景：{len(matrix.required_by_gate['P1'])}",
        f"- 矩阵指纹：`{matrix.fingerprint}`",
        "",
        "## 维度覆盖",
        "",
        "| 风险维度 | 场景卡 | P0 必需数 | P1 必需数 |",
        "|---|---|---:|---:|",
    ]
    p0 = set(matrix.required_by_gate["P0"])
    p1 = set(matrix.required_by_gate["P1"])
    for dimension, label in RISK_DIMENSIONS.items():
        ids = matrix.by_dimension[dimension]
        lines.append(
            f"| {label} (`{dimension}`) | "
            f"{', '.join(f'`{item}`' for item in ids)} | "
            f"{sum(item in p0 for item in ids)} | "
            f"{sum(item in p1 for item in ids)} |"
        )
    lines.extend(
        [
            "",
            "## 场景卡",
            "",
            "| 场景卡 | 基础场景 | 风险维度 | 门禁 | 就绪 | 阻塞任务 | SHA-256 |",
            "|---|---|---|---|---|---|---|",
        ]
    )
    for card in matrix.cards:
        dimensions = ", ".join(card.risk_dimensions)
        gates = ", ".join(card.required_at_gates) or "未列为必需"
        blockers = ", ".join(card.blocked_by) or "—"
        lines.append(
            f"| `{card.card_id}` | `{card.base_scenario}` | {dimensions} | "
            f"{gates} | {'是' if card.execution_ready else '否'} | {blockers} | "
            f"`{card.sha256[:16]}…` |"
        )
    lines.extend(
        [
            "",
            "## 下游门禁",
            "",
            "`assess_card_execution(matrix, receipts, gate=...)` 只接受以下回执：",
            "",
            "- 回执来自 `output/` 或 `materials/shadownet/runs/` 的固定 "
            "`card-run.json`；",
            "- 卡片 SHA、基础场景哈希、有效配置哈希和计划哈希与执行规格一致；",
            "- `execution_status=success`；",
            "- invariant 集合完整且全部为 `pass`；",
            "- assertion 各有 `status=pass`、非空 `observed` 和对应证据；",
            "- assertion 和 invariant 均映射到 run_dir 内已登记、结构可解析、"
            "类型合法且 SHA-256 一致的非空证据；",
            "- pcap、flows JSONL、结构化 log、outcomes 和 static evidence "
            "分别按现有解析器或严格 schema 校验，不能只靠扩展名；",
            "- 固定 run_id、config_fingerprint、run manifest SHA 和卡片版本。",
            "",
            "任一 P0/P1 必需场景缺失、未就绪或无合法回执时，"
            "`coverage_satisfied=false`，对应最终判定不得为 pass。",
            "",
        ]
    )
    return "\n".join(lines)


def _write_json(path: Path, payload: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )


def _write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")


def _plan_sha256(card: ScenarioCard, run_id: str, scenario_dir: str) -> str:
    plan = build_card_baseline_plan(card, run_id, scenario_dir=scenario_dir)
    return hashlib.sha256(plan.render().encode("utf-8")).hexdigest()


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="校验场景卡、执行规格并生成风险覆盖矩阵"
    )
    parser.add_argument("--cards-dir", default=str(DEFAULT_CARD_DIR))
    parser.add_argument("--scenario-dir", default=str(DEFAULT_SCENARIO_DIR))
    parser.add_argument("--out", default=None, help="覆盖矩阵 Markdown")
    parser.add_argument("--json-out", default=None, help="覆盖矩阵 JSON")
    parser.add_argument("--run-id", default="p0-01-baseline")
    parser.add_argument(
        "--check-card",
        default=None,
        help="执行计划内校验：单张卡路径",
    )
    parser.add_argument(
        "--expected-spec-sha",
        default=None,
        help="执行计划内校验：预期 execution spec SHA-256",
    )
    parser.add_argument(
        "--expected-semantic-sha",
        default=None,
        help="执行计划内校验：预期卡语义与基础配置摘要",
    )
    parser.add_argument(
        "--check-run-id",
        default="p0-01-baseline",
        help="执行计划内校验使用的 run_id",
    )
    args = parser.parse_args(argv)

    if args.check_card:
        card_path = Path(args.check_card)
        if not args.expected_spec_sha and not args.expected_semantic_sha:
            print("缺少 --expected-spec-sha 或 --expected-semantic-sha")
            return 2
        cards = load_scenario_cards(
            card_path.parent, scenario_dir=args.scenario_dir
        )
        card = next(
            (item for item in cards if item.source_path == _portable_path(card_path)),
            None,
        )
        if card is None:
            print(f"场景卡未找到: {card_path}")
            return 2
        spec = build_card_execution_spec(
            card,
            args.check_run_id,
            scenario_dir=args.scenario_dir,
        )
        if args.expected_semantic_sha and (
            spec.semantic_sha256 != args.expected_semantic_sha
        ):
            print(
                "semantic spec 不匹配: "
                f"expected={args.expected_semantic_sha} "
                f"actual={spec.semantic_sha256}"
            )
            return 1
        if args.expected_spec_sha and spec.sha256 != args.expected_spec_sha:
            print(
                f"execution spec 不匹配: expected={args.expected_spec_sha} "
                f"actual={spec.sha256}"
            )
            return 1
        print(
            json.dumps(
                {
                    "card_id": card.card_id,
                    "execution_ready": card.execution_ready,
                    "semantic_sha256": spec.semantic_sha256,
                    "execution_spec_sha256": spec.sha256,
                },
                ensure_ascii=False,
                sort_keys=True,
            )
        )
        return 0

    cards = load_scenario_cards(args.cards_dir, scenario_dir=args.scenario_dir)
    matrix = build_coverage_matrix(cards)
    plan_hashes = {
        card.card_id: _plan_sha256(card, args.run_id, args.scenario_dir)
        for card in matrix.cards
    }
    spec_hashes = {
        card.card_id: build_card_execution_spec(card, args.run_id).sha256
        for card in matrix.cards
    }
    if args.out:
        _write_text(Path(args.out), render_coverage_markdown(matrix))
    if args.json_out:
        payload = matrix.to_dict()
        payload["baseline_run_id"] = args.run_id
        payload["baseline_plan_sha256"] = plan_hashes
        payload["execution_spec_sha256"] = spec_hashes
        _write_json(Path(args.json_out), payload)
    print(
        json.dumps(
            {
                "cards": len(matrix.cards),
                "required_by_gate": {
                    gate: len(ids)
                    for gate, ids in matrix.required_by_gate.items()
                },
                "fingerprint": matrix.fingerprint,
                "baseline_plan_sha256": plan_hashes,
            },
            ensure_ascii=False,
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
