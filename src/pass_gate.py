"""Pass v2：三维证据坐标与六门槛。

本模块只做准入收敛，不替代 ``src.exposure`` 的风险计算。只有当原始
``ExposureResult`` 和六门槛都为 pass 时，最终结果才保持 pass；任何门禁失败
只能降级为 conditional 或 reject。
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any, Mapping, Sequence

from src.config import BASELINE_PATH, load_yaml
from src.exposure import ExposureResult
from src.mud import render_mud_json, validate_mud_structure
from src.mud_signature import MudTrustError, assess_mud_trust
from src.schema import Evidence, EvidenceLevel, Verdict
from src.shadownet.risk_matrix import (
    CoverageStatus,
    assess_card_execution,
    build_coverage_matrix,
    load_card_execution_receipt,
    load_scenario_cards,
)

__all__ = [
    "EnvironmentFidelity",
    "EvidenceCoordinate",
    "GateStatus",
    "GateResult",
    "PassGateConfig",
    "PassGateContext",
    "PassGateResult",
    "build_scenario_coverage_from_run_dirs",
    "evaluate_and_apply_pass_gate_from_path",
    "evaluate_pass_gate_from_path",
    "load_pass_gate_context",
]

_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_GATE_IDS = (
    "artifact_integrity",
    "environment_fidelity",
    "scenario_coverage",
    "behavior_stability",
    "identity_policy_source",
    "deterministic_security_rollback",
)
_POLICY_ORIGINS = frozenset(
    {"manufacturer-mud", "organization-policy", "observed-recommendation"}
)
_APPROVAL_STATUSES = frozenset({"approved", "pending", "rejected"})
_CONTEXT_SCHEMA = "firmware-admission.pass-gate-context/2"
_ARTIFACT_SCHEMA = "firmware-admission.artifact-manifest/1"
_ENVIRONMENT_SCHEMA = "firmware-admission.environment-evidence/1"
_STABILITY_SCHEMA = "firmware-admission.stability-evidence/1"
_IDENTITY_SCHEMA = "firmware-admission.identity-evidence/1"
_SECURITY_SCHEMA = "firmware-admission.security-rollback-evidence/1"
_PROVENANCE_SCHEMA = "admission.policy-provenance/1"
_SERVICE_SCHEMA = "firmware-admission.service-probe/1"
_STABILITY_RUN_SCHEMA = "firmware-admission.stability-run/1"
_SECURITY_RUN_SCHEMA = "firmware-admission.security-run/1"
_APPROVAL_SCHEMA = "firmware-admission.policy-approval/1"
_USERLAND_SCHEMA = "firmware-admission.userland-evidence/1"


class EnvironmentFidelity(str, Enum):
    STATIC = "static"
    STUB = "stub"
    FIRMAE = "firmae"
    PHYSICAL = "physical"


class GateStatus(str, Enum):
    PASS = "pass"
    CONDITIONAL = "conditional"
    REJECT = "reject"


@dataclass(frozen=True)
class PassGateConfig:
    min_stability_runs: int = 3
    min_endpoint_jaccard: float = 0.85
    required_environment: tuple[EnvironmentFidelity, ...] = (
        EnvironmentFidelity.FIRMAE,
        EnvironmentFidelity.PHYSICAL,
    )
    require_artifact_manifest: bool = True


@dataclass(frozen=True)
class EvidenceCoordinate:
    evidence_level: EvidenceLevel | None
    environment_fidelity: EnvironmentFidelity
    scenario_coverage: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "evidence_level": (
                self.evidence_level.value if self.evidence_level else None
            ),
            "environment_fidelity": self.environment_fidelity.value,
            "scenario_coverage": self.scenario_coverage,
        }


@dataclass(frozen=True)
class GateResult:
    gate_id: str
    status: GateStatus
    reasons: tuple[str, ...]
    evidence_refs: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "gate_id": self.gate_id,
            "status": self.status.value,
            "reasons": list(self.reasons),
            "evidence_refs": list(self.evidence_refs),
        }


@dataclass(frozen=True)
class PassGateContext:
    source_url: str
    firmware_sha256: str
    artifact_manifest_sha256: str
    environment_fidelity: EnvironmentFidelity
    userland_reached: bool
    target_service_reachable: bool
    scenario_coverage: CoverageStatus
    stability_runs: int
    endpoint_jaccard: float
    key_service_stable: bool
    identity_conflict: bool
    policy_origin: str
    signature_verified: bool
    device_binding_verified: bool
    policy_expansion_requested: bool
    approval_status: str
    lifecycle_expansion_allowed: bool
    policy_replay_ok: bool
    rollback_ok: bool
    evidence_refs: Mapping[str, tuple[str, ...]] = field(default_factory=dict)
    evidence_root: str = ""
    scenario_run_dirs: tuple[str, ...] = ()
    gate_evidence: Mapping[str, Mapping[str, Any]] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.policy_origin not in _POLICY_ORIGINS:
            raise ValueError(f"未知 policy_origin: {self.policy_origin!r}")
        if self.approval_status not in _APPROVAL_STATUSES:
            raise ValueError(f"未知 approval_status: {self.approval_status!r}")
        if not 0.0 <= self.endpoint_jaccard <= 1.0:
            raise ValueError("endpoint_jaccard 必须在 [0.0, 1.0]")
        if self.stability_runs < 0:
            raise ValueError("stability_runs 不能为负数")
        if not isinstance(self.evidence_refs, Mapping):
            raise ValueError("evidence_refs 必须是对象")
        for gate_id, refs in self.evidence_refs.items():
            if gate_id not in _GATE_IDS:
                raise ValueError(f"evidence_refs 含未知门槛: {gate_id!r}")
            if not isinstance(refs, (list, tuple)):
                raise ValueError(f"evidence_refs[{gate_id!r}] 必须是 list")
            for index, ref in enumerate(refs):
                _text(ref, f"evidence_refs[{gate_id!r}][{index}]")
        for gate_id in _GATE_IDS:
            if gate_id not in self.gate_evidence:
                raise ValueError(f"上下文缺少门槛证据: {gate_id}")
        paths = tuple(Path(item) for item in self.scenario_run_dirs)
        if any(path.is_absolute() for path in paths):
            raise ValueError("scenario_run_dirs 只能使用相对 evidence_root 的路径")


@dataclass(frozen=True)
class PassGateResult:
    """六门槛展示结果；不得作为调用方可注入的最终裁定凭证。"""

    coordinate: EvidenceCoordinate
    gates: tuple[GateResult, ...]
    verdict: Verdict
    reasons: tuple[str, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": "firmware-admission.pass-gate/2",
            "coordinate": self.coordinate.to_dict(),
            "gates": [gate.to_dict() for gate in self.gates],
            "verdict": self.verdict.value,
            "reasons": list(self.reasons),
        }


def _mapping(value: Any, field_name: str) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise ValueError(f"{field_name} 必须是对象")
    return dict(value)


def _bool(value: Any, field_name: str) -> bool:
    if not isinstance(value, bool):
        raise ValueError(f"{field_name} 必须是 bool")
    return value


def _number(value: Any, field_name: str, minimum: float, maximum: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{field_name} 必须是数值")
    number = float(value)
    if not minimum <= number <= maximum:
        raise ValueError(f"{field_name} 必须在 [{minimum}, {maximum}]")
    return number


def _integer(value: Any, field_name: str, minimum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{field_name} 必须是整数")
    if value < minimum:
        raise ValueError(f"{field_name} 不能小于 {minimum}")
    return value


def _text(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name} 必须是非空字符串")
    return value.strip()


def _text_tuple(value: Any, field_name: str) -> tuple[str, ...]:
    if not isinstance(value, list):
        raise ValueError(f"{field_name} 必须是 list")
    return tuple(_text(item, f"{field_name}[{index}]") for index, item in enumerate(value))


def _coverage_status(value: Any) -> CoverageStatus:
    data = _mapping(value, "scenario_coverage")
    return CoverageStatus(
        gate=_text(data.get("gate"), "scenario_coverage.gate"),
        required_card_ids=_text_tuple(
            data.get("required_card_ids"), "scenario_coverage.required_card_ids"
        ),
        valid_executed_card_ids=_text_tuple(
            data.get("valid_executed_card_ids"),
            "scenario_coverage.valid_executed_card_ids",
        ),
        missing_card_ids=_text_tuple(
            data.get("missing_card_ids", []), "scenario_coverage.missing_card_ids"
        ),
        not_ready_card_ids=_text_tuple(
            data.get("not_ready_card_ids", []),
            "scenario_coverage.not_ready_card_ids",
        ),
        invalid_receipts=_text_tuple(
            data.get("invalid_receipts", []), "scenario_coverage.invalid_receipts"
        ),
        coverage_satisfied=_bool(
            data.get("coverage_satisfied"),
            "scenario_coverage.coverage_satisfied",
        ),
    )


def _evidence_ref_map(value: Any) -> dict[str, tuple[str, ...]]:
    raw = _mapping(value if value is not None else {}, "evidence_refs")
    result: dict[str, tuple[str, ...]] = {}
    for raw_gate_id, raw_refs in raw.items():
        gate_id = _text(raw_gate_id, "evidence_refs.key")
        if gate_id not in _GATE_IDS:
            raise ValueError(f"evidence_refs 含未知门槛: {gate_id!r}")
        if not isinstance(raw_refs, list):
            raise ValueError(f"evidence_refs[{gate_id!r}] 必须是 list")
        result[gate_id] = _text_tuple(
            raw_refs, f"evidence_refs[{gate_id!r}]"
        )
    return result


def _is_redirecting_directory(path: Path) -> bool:
    if path.is_symlink():
        return True
    is_junction = getattr(path, "is_junction", None)
    return bool(is_junction and is_junction())


def _relative_parts(ref: str, field_name: str) -> tuple[str, ...]:
    path_text = ref.partition("#sha256=")[0]
    if not path_text:
        raise ValueError(f"{field_name} 缺少文件路径")
    windows_path = PureWindowsPath(path_text)
    path = PurePosixPath(path_text)
    if (
        path.is_absolute()
        or path.drive
        or windows_path.is_absolute()
        or windows_path.drive
        or "\\" in path_text
        or ".." in path.parts
    ):
        raise ValueError(f"{field_name} 必须是 evidence_root 内的相对路径")
    if not path.parts or path.parts == (".",):
        raise ValueError(f"{field_name} 不能指向 evidence_root 本身")
    return path.parts


def _secure_path(root: Path, ref: str, field_name: str, *, directory: bool) -> Path:
    current = root
    for part in _relative_parts(ref, field_name):
        current = current / part
        if not current.exists():
            raise ValueError(f"{field_name} 路径不存在: {ref.partition('#')[0]}")
        if _is_redirecting_directory(current):
            raise ValueError(f"{field_name} 不允许 symlink/junction")
    try:
        current.relative_to(root)
    except ValueError:
        raise ValueError(f"{field_name} 逃逸 evidence_root") from None
    try:
        info = os.lstat(current)
    except OSError as exc:
        raise ValueError(f"{field_name} 无法读取: {exc}") from None
    if directory:
        if not stat.S_ISDIR(info.st_mode):
            raise ValueError(f"{field_name} 必须是目录")
        return current
    if not stat.S_ISREG(info.st_mode):
        raise ValueError(f"{field_name} 必须是普通文件")
    if info.st_nlink != 1:
        raise ValueError(f"{field_name} 不允许硬链接")
    return current


def _hash_ref(path: Path, root: Path, expected: str | None = None) -> str:
    actual = hashlib.sha256(path.read_bytes()).hexdigest()
    if expected is not None and expected != actual:
        raise ValueError("证据 SHA-256 与文件不一致")
    return f"{path.relative_to(root).as_posix()}#sha256={actual}"


def _load_json_doc(root: Path, ref: str, field_name: str) -> tuple[dict[str, Any], str]:
    path = _secure_path(root, ref, field_name, directory=False)
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"{field_name} JSON 非法: {exc.msg}") from None
    return _mapping(payload, field_name), _hash_ref(path, root)


def _raw_refs(raw: Any, root: Path, field_name: str) -> tuple[str, ...]:
    if not isinstance(raw, list) or not raw:
        raise ValueError(f"{field_name} 必须是非空 list")
    refs = []
    for index, item in enumerate(raw):
        ref = _text(item, f"{field_name}[{index}]")
        path = _secure_path(root, ref, f"{field_name}[{index}]", directory=False)
        refs.append(_hash_ref(path, root))
    return tuple(refs)


def _load_jsonl_ref(
    root: Path, ref: str, field_name: str
) -> tuple[list[dict[str, Any]], str]:
    path = _secure_path(root, ref, field_name, directory=False)
    rows: list[dict[str, Any]] = []
    for line_number, line in enumerate(
        path.read_text(encoding="utf-8").splitlines(), start=1
    ):
        if not line.strip():
            continue
        try:
            payload = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(
                f"{field_name}:{line_number} JSONL 非法: {exc.msg}"
            ) from None
        rows.append(_mapping(payload, f"{field_name}:{line_number}"))
    if not rows:
        raise ValueError(f"{field_name} 不能为空")
    return rows, _hash_ref(path, root)


def _schema_name(doc: Mapping[str, Any], expected: str, field_name: str) -> None:
    if doc.get("schema") != expected:
        raise ValueError(f"{field_name}.schema 必须是 {expected}")


def _load_artifact_evidence(
    root: Path, ref: str
) -> tuple[str, str, str, tuple[str, ...], dict[str, Any]]:
    doc, manifest_ref = _load_json_doc(root, ref, "artifact_manifest")
    _schema_name(doc, _ARTIFACT_SCHEMA, "artifact_manifest")
    firmware = _mapping(doc.get("firmware"), "artifact_manifest.firmware")
    firmware_path = _text(firmware.get("path"), "artifact_manifest.firmware.path")
    firmware_sha = _text(
        firmware.get("sha256"), "artifact_manifest.firmware.sha256"
    ).lower()
    if not _SHA256.fullmatch(firmware_sha):
        raise ValueError("artifact_manifest.firmware.sha256 格式非法")
    source_url = _text(
        firmware.get("source_url"), "artifact_manifest.firmware.source_url"
    )
    path = _secure_path(
        root, firmware_path, "artifact_manifest.firmware.path", directory=False
    )
    firmware_ref = _hash_ref(path, root, firmware_sha)
    files = doc.get("files")
    if not isinstance(files, list) or not files:
        raise ValueError("artifact_manifest.files 必须是非空 list")
    matched = False
    for index, item in enumerate(files):
        entry = _mapping(item, f"artifact_manifest.files[{index}]")
        if entry.get("path") == firmware_path:
            matched = entry.get("sha256") == firmware_sha
    if not matched:
        raise ValueError("artifact_manifest.files 未绑定固件路径与 SHA-256")
    return (
        source_url,
        firmware_sha,
        manifest_ref.rsplit("#sha256=", 1)[1],
        (firmware_ref, manifest_ref),
        doc,
    )


def _load_environment_evidence(
    root: Path, ref: str
) -> tuple[EnvironmentFidelity, bool, bool, tuple[str, ...], dict[str, Any]]:
    doc, doc_ref = _load_json_doc(root, ref, "environment")
    _schema_name(doc, _ENVIRONMENT_SCHEMA, "environment")
    fidelity = EnvironmentFidelity(
        _text(doc.get("environment_fidelity"), "environment.environment_fidelity")
    )
    userland = _bool(doc.get("userland_reached"), "environment.userland_reached")
    userland_ref = _text(
        doc.get("userland_raw_ref"), "environment.userland_raw_ref"
    )
    userland_raw, userland_hash_ref = _load_json_doc(
        root, userland_ref, "environment.userland_raw_ref"
    )
    _schema_name(userland_raw, _USERLAND_SCHEMA, "environment.userland_raw")
    raw_userland = _bool(
        userland_raw.get("userland_reached"),
        "environment.userland_raw.userland_reached",
    )
    _text(userland_raw.get("observed"), "environment.userland_raw.observed")
    if raw_userland != userland:
        raise ValueError("environment.userland_reached 与 raw 证据不一致")
    services = doc.get("services")
    if not isinstance(services, list) or not services:
        raise ValueError("environment.services 必须是非空 list")
    observed_reachability: list[bool] = []
    refs: list[str] = [doc_ref, userland_hash_ref]
    for index, item in enumerate(services):
        service = _mapping(item, f"environment.services[{index}]")
        name = _text(service.get("name"), f"environment.services[{index}].name")
        host = _text(service.get("host"), f"environment.services[{index}].host")
        port = _integer(service.get("port"), f"environment.services[{index}].port", 1)
        protocol = service.get("protocol")
        if protocol not in {"tcp", "udp"}:
            raise ValueError(f"environment.services[{index}].protocol 必须是 tcp/udp")
        raw_ref = _text(
            service.get("raw_ref"), f"environment.services[{index}].raw_ref"
        )
        raw, raw_hash_ref = _load_json_doc(
            root, raw_ref, f"environment.services[{index}].raw_ref"
        )
        _schema_name(raw, _SERVICE_SCHEMA, f"environment.services[{index}].raw")
        if (
            raw.get("name") != name
            or raw.get("host") != host
            or raw.get("port") != port
            or raw.get("protocol") != protocol
        ):
            raise ValueError("environment 服务声明与 raw 探测不一致")
        raw_reachable = _bool(
            raw.get("reachable"),
            f"environment.services[{index}].raw.reachable",
        )
        _text(raw.get("observed"), f"environment.services[{index}].raw.observed")
        if raw_reachable != _bool(
            service.get("reachable"), f"environment.services[{index}].reachable"
        ):
            raise ValueError("environment 服务可达性与 raw 探测不一致")
        observed_reachability.append(raw_reachable)
        refs.append(raw_hash_ref)
    return (
        fidelity,
        userland,
        any(observed_reachability),
        tuple(refs),
        doc,
    )


def _load_stability_evidence(
    root: Path, ref: str
) -> tuple[int, float, bool, tuple[str, ...], dict[str, Any]]:
    doc, doc_ref = _load_json_doc(root, ref, "stability")
    _schema_name(doc, _STABILITY_SCHEMA, "stability")
    run_ids = _text_tuple(doc.get("run_ids"), "stability.run_ids")
    if len(run_ids) < 3 or len(set(run_ids)) != len(run_ids):
        raise ValueError("stability.run_ids 至少 3 个且不能重复")
    endpoint_sets = doc.get("endpoint_sets")
    if not isinstance(endpoint_sets, list) or len(endpoint_sets) != len(run_ids):
        raise ValueError("stability.endpoint_sets 必须与 run_ids 等长")
    declared_sets: list[set[str]] = []
    for index, raw in enumerate(endpoint_sets):
        values = set(_text_tuple(raw, f"stability.endpoint_sets[{index}]"))
        if not values:
            raise ValueError(f"stability.endpoint_sets[{index}] 不能为空")
        declared_sets.append(values)
    raw_values = _raw_refs(doc.get("raw_refs"), root, "stability.raw_refs")
    if len(raw_values) != len(run_ids):
        raise ValueError("stability.raw_refs 必须与 run_ids 一一对应")
    derived_run_ids: list[str] = []
    derived_sets: list[set[str]] = []
    service_observed: dict[str, list[bool]] = {}
    run_service_sets: list[set[str]] = []
    for index, (run_id, raw_ref) in enumerate(zip(run_ids, raw_values, strict=True)):
        rows, _ = _load_jsonl_ref(
            root,
            raw_ref.partition("#sha256=")[0],
            f"stability.raw_refs[{index}]",
        )
        file_run_ids: set[str] = set()
        endpoints: set[str] = set()
        file_services: set[str] = set()
        for row_index, row in enumerate(rows):
            _schema_name(
                row,
                _STABILITY_RUN_SCHEMA,
                f"stability.raw_refs[{index}][{row_index}]",
            )
            file_run_ids.add(
                _text(
                    row.get("run_id"),
                    f"stability.raw_refs[{index}][{row_index}].run_id",
                )
            )
            endpoints.update(
                _text_tuple(
                    row.get("endpoints"),
                    f"stability.raw_refs[{index}][{row_index}].endpoints",
                )
            )
            services = row.get("key_services")
            if not isinstance(services, list):
                raise ValueError("stability raw.key_services 必须是 list")
            row_services: set[str] = set()
            for service_index, raw_service in enumerate(services):
                service = _mapping(
                    raw_service,
                    f"stability.raw_refs[{index}][{row_index}].key_services[{service_index}]",
                )
                service_name = _text(
                    service.get("name"),
                    f"stability.raw_refs[{index}][{row_index}].key_services[{service_index}].name",
                )
                reachable = _bool(
                    service.get("reachable"),
                    f"stability.raw_refs[{index}][{row_index}].key_services[{service_index}].reachable",
                )
                if service_name in row_services:
                    raise ValueError("同一稳定性 raw 行包含重复 key_service")
                row_services.add(service_name)
                service_observed.setdefault(service_name, []).append(reachable)
            file_services.update(row_services)
        if file_run_ids != {run_id}:
            raise ValueError("stability raw run_id 与 run_ids 不一致")
        if not endpoints:
            raise ValueError("stability raw endpoints 不能为空")
        if not file_services:
            raise ValueError("stability raw key_services 不能为空")
        derived_run_ids.append(run_id)
        derived_sets.append(endpoints)
        run_service_sets.append(file_services)
    if any(names != run_service_sets[0] for names in run_service_sets[1:]):
        raise ValueError("stability 各次重置的关键服务集合不一致")
    if derived_sets != declared_sets:
        raise ValueError("stability.raw_refs 的 endpoint_sets 与汇总不一致")
    union = set().union(*derived_sets)
    intersection = set.intersection(*derived_sets)
    actual = len(intersection) / len(union) if union else 0.0
    claimed = _number(doc.get("endpoint_jaccard"), "stability.endpoint_jaccard", 0.0, 1.0)
    if abs(actual - claimed) > 1e-9:
        raise ValueError("stability.endpoint_jaccard 与 endpoint_sets 不一致")
    services = doc.get("key_services")
    if not isinstance(services, list) or not services:
        raise ValueError("stability.key_services 必须是非空 list")
    declared_stable: dict[str, bool] = {}
    for index, item in enumerate(services):
        service = _mapping(item, f"stability.key_services[{index}]")
        name = _text(service.get("name"), f"stability.key_services[{index}].name")
        declared_stable[name] = _bool(
            service.get("stable"), f"stability.key_services[{index}].stable"
        )
    if set(declared_stable) != set(service_observed):
        raise ValueError("stability key_services 与 raw 服务集合不一致")
    if any(len(service_observed[name]) != len(run_ids) for name in service_observed):
        raise ValueError("stability 关键服务必须每次重置各观测一次")
    derived_stable = {
        name: bool(values) and all(values)
        for name, values in service_observed.items()
    }
    if derived_stable != declared_stable:
        raise ValueError("stability key_services 稳定性与 raw 不一致")
    return (
        len(derived_run_ids),
        actual,
        all(derived_stable.values()),
        (doc_ref, *raw_values),
        doc,
    )


_CONTRACT_ACL_RULE = re.compile(
    r"^(?P<action>permit|deny)\s+(?:tcp|udp)\s+any\s+"
    r"(?:host|vendor-group|asn)\s+\S+\s+eq\s+(?P<port>\d{1,5})"
    r"(?:\s+#.*)?$",
    re.IGNORECASE,
)


def _policy_requests_expansion(root: Path, ref: str) -> tuple[bool, str]:
    doc, doc_ref = _load_json_doc(root, ref, "identity.acl_path")
    _schema_name(doc, "admission.acl/1", "identity ACL")
    rules = doc.get("rules")
    if not isinstance(rules, list):
        raise ValueError("identity ACL rules 必须是 list")
    expands = False
    for index, item in enumerate(rules):
        text = _text(item, f"identity ACL rules[{index}]")
        if text.startswith("{"):
            try:
                payload = json.loads(text)
            except json.JSONDecodeError as exc:
                raise ValueError(
                    f"identity ACL rules[{index}] JSON 非法: {exc.msg}"
                ) from None
            rule = _mapping(payload, f"identity ACL rules[{index}]")
            if set(rule) not in ({"allow"}, {"deny"}):
                raise ValueError(
                    f"identity ACL rules[{index}] 必须且只能包含 allow 或 deny"
                )
            action = next(iter(rule))
            _mapping(rule[action], f"identity ACL rules[{index}].{action}")
            expands = expands or action == "allow"
            continue
        match = _CONTRACT_ACL_RULE.fullmatch(text)
        if match is None:
            raise ValueError(f"identity ACL rules[{index}] 无法解析")
        port = int(match.group("port"))
        if not 1 <= port <= 65535:
            raise ValueError(f"identity ACL rules[{index}] 端口越界")
        expands = expands or match.group("action").lower() == "permit"
    return expands, doc_ref


def _optional_sha(value: Any, field_name: str) -> str | None:
    if value is None:
        return None
    digest = _text(value, field_name).lower()
    if not _SHA256.fullmatch(digest):
        raise ValueError(f"{field_name} 格式非法")
    return digest


def _optional_secure_file(
    root: Path, value: Any, field_name: str
) -> tuple[Path | None, str | None]:
    if value is None:
        return None, None
    ref = _text(value, field_name)
    path = _secure_path(root, ref, field_name, directory=False)
    return path, _hash_ref(path, root)


def _aware_datetime(value: Any, field_name: str) -> datetime:
    text = _text(value, field_name)
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        raise ValueError(f"{field_name} 必须是 ISO 8601 时间") from None
    if parsed.tzinfo is None:
        raise ValueError(f"{field_name} 必须包含时区")
    return parsed


def _verify_provenance_artifacts(
    provenance: Mapping[str, Any],
    contract_dir: Path,
) -> None:
    artifacts = _mapping(provenance.get("artifacts"), "identity.provenance.artifacts")
    mud_hash = _text(
        artifacts.get("mud_sha256"), "identity.provenance.artifacts.mud_sha256"
    )
    canonical_hash = _text(
        artifacts.get("mud_canonical_sha256"),
        "identity.provenance.artifacts.mud_canonical_sha256",
    )
    acl_hash = _text(
        artifacts.get("policy_acl_sha256"),
        "identity.provenance.artifacts.policy_acl_sha256",
    )
    intent_hash = _text(
        artifacts.get("policy_intent_sha256"),
        "identity.provenance.artifacts.policy_intent_sha256",
    )
    mud_bytes = (contract_dir / "policy.mud.json").read_bytes()
    acl_bytes = (contract_dir / "policy.acl.json").read_bytes()
    try:
        mud_doc = _mapping(json.loads(mud_bytes), "contract policy.mud.json")
        acl_doc = _mapping(json.loads(acl_bytes), "contract policy.acl.json")
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"契约策略 JSON 非法: {exc}") from None
    rules = acl_doc.get("rules")
    if not isinstance(rules, list):
        raise ValueError("contract policy.acl.json rules 必须是 list")
    actual = {
        "mud_sha256": hashlib.sha256(mud_bytes).hexdigest(),
        "mud_canonical_sha256": hashlib.sha256(
            render_mud_json(mud_doc).encode("utf-8")
        ).hexdigest(),
        "policy_acl_sha256": hashlib.sha256(acl_bytes).hexdigest(),
        "policy_intent_sha256": hashlib.sha256(
            json.dumps(
                rules, ensure_ascii=False, separators=(",", ":")
            ).encode("utf-8")
        ).hexdigest(),
    }
    declared = {
        "mud_sha256": mud_hash,
        "mud_canonical_sha256": canonical_hash,
        "policy_acl_sha256": acl_hash,
        "policy_intent_sha256": intent_hash,
    }
    if declared != actual:
        raise ValueError("identity provenance 制品哈希与契约包不一致")


def _verify_contract_manifest(contract_dir: Path) -> bool:
    # contract/report 与 pass_gate 存在模块级依赖，延迟导入避免循环导入。
    from src.contract import verify_manifest

    return verify_manifest(contract_dir)


def _verify_approval_document(
    root: Path,
    identity: Mapping[str, Any],
    *,
    expansion_requested: bool,
    approval_status: str,
    contract_id: str,
) -> tuple[str, ...]:
    if not expansion_requested:
        return ()
    ref = _text(identity.get("approval_path"), "identity.approval_path")
    approval, approval_ref = _load_json_doc(root, ref, "identity.approval_path")
    _schema_name(approval, _APPROVAL_SCHEMA, "identity.approval")
    if approval.get("approval_status") != "approved" or approval_status != "approved":
        raise ValueError("权限扩张要求组织策略审批文档和 provenance 均为 approved")
    _text(approval.get("approved_by"), "identity.approval.approved_by")
    _aware_datetime(approval.get("approved_at"), "identity.approval.approved_at")
    if approval.get("contract_id") != contract_id:
        raise ValueError("审批文档与准入契约 contract_id 不一致")
    return (approval_ref,)


def _load_identity_evidence(
    root: Path, ref: str
) -> tuple[bool, str, bool, bool, bool, str, bool, tuple[str, ...], dict[str, Any]]:
    doc, doc_ref = _load_json_doc(root, ref, "identity")
    _schema_name(doc, _IDENTITY_SCHEMA, "identity")
    conflicts = doc.get("conflicts", [])
    if not isinstance(conflicts, list):
        raise ValueError("identity.conflicts 必须是 list")
    for index, item in enumerate(conflicts):
        _text(item, f"identity.conflicts[{index}]")
    contract_ref = _text(doc.get("contract_dir"), "identity.contract_dir")
    contract_dir = _secure_path(
        root, contract_ref, "identity.contract_dir", directory=True
    )
    if not _verify_contract_manifest(contract_dir):
        raise ValueError("identity.contract_dir manifest、文件集合或哈希校验失败")
    provenance_ref = f"{contract_ref}/policy.provenance.json"
    admission_ref = f"{contract_ref}/admission.json"
    provenance, _ = _load_json_doc(root, provenance_ref, "identity.provenance")
    admission, _ = _load_json_doc(root, admission_ref, "identity.admission")
    _schema_name(provenance, _PROVENANCE_SCHEMA, "identity.provenance")
    _schema_name(admission, "admission.contract/1", "identity.admission")
    _verify_provenance_artifacts(provenance, contract_dir)
    policy = _mapping(admission.get("policy"), "identity.admission.policy")
    if policy.get("provenance_file") != "policy.provenance.json":
        raise ValueError("admission policy 未绑定 policy.provenance.json")
    if admission.get("approval_status") != provenance.get("approval_status"):
        raise ValueError("admission 与 provenance approval_status 不一致")
    acl_path = f"{contract_ref}/policy.acl.json"
    expansion, acl_ref = _policy_requests_expansion(root, acl_path)
    mud_doc, mud_ref = _load_json_doc(
        root, f"{contract_ref}/policy.mud.json", "identity.policy.mud"
    )
    validate_mud_structure(mud_doc)
    mud_has_accept = any(
        ace.get("actions", {}).get("forwarding") == "accept"
        for acl in mud_doc["ietf-access-control-list:acls"]["acl"]
        for ace in acl["aces"]["ace"]
    )
    expansion = expansion or mud_has_accept
    assessed = _aware_datetime(doc.get("assessed_at"), "identity.assessed_at")
    signature_path, signature_ref = _optional_secure_file(
        root, doc.get("signature_path"), "identity.signature_path"
    )
    anchor_path, anchor_ref = _optional_secure_file(
        root, doc.get("trust_anchor_path"), "identity.trust_anchor_path"
    )
    certificate_path, certificate_ref = _optional_secure_file(
        root,
        doc.get("device_certificate_path"),
        "identity.device_certificate_path",
    )
    if (signature_path is None) != (anchor_path is None):
        raise ValueError("identity 签名与 trust anchor 必须同时提供")
    if certificate_path is not None and anchor_path is None:
        raise ValueError("设备证书绑定必须同时提供 trust anchor")
    artifacts = _mapping(
        provenance.get("artifacts"), "identity.provenance.artifacts"
    )
    claimed_files = {
        "signature_sha256": signature_path,
        "trust_anchor_sha256": anchor_path,
        "device_certificate_sha256": certificate_path,
    }
    for field_name, path in claimed_files.items():
        claimed = _optional_sha(
            artifacts.get(field_name),
            f"identity.provenance.artifacts.{field_name}",
        )
        actual = (
            hashlib.sha256(path.read_bytes()).hexdigest()
            if path is not None
            else None
        )
        if claimed != actual:
            raise ValueError(f"identity {field_name} 与 provenance 声明不一致")
    try:
        derived = assess_mud_trust(
            mud_doc,
            assessed_at=assessed,
            policy_origin=_text(
                provenance.get("origin"), "identity.provenance.origin"
            ),
            approval_status=_text(
                provenance.get("approval_status"),
                "identity.provenance.approval_status",
            ),
            signature_path=signature_path,
            trust_anchor_path=anchor_path,
            device_cert_path=certificate_path,
            mud_bytes=(contract_dir / "policy.mud.json").read_bytes(),
            work_dir=contract_dir,
        )
    except MudTrustError as exc:
        raise ValueError(f"identity MUD/CMS 信任复核失败: {exc}") from None
    for key in (
        "origin",
        "approval_status",
        "may_expand_permissions",
        "signature",
        "device_binding",
        "lifecycle",
        "reasons",
    ):
        if derived.get(key) != provenance.get(key):
            raise ValueError(f"identity provenance.{key} 未通过独立复核")
    if policy.get("may_expand_permissions") != derived["may_expand_permissions"]:
        raise ValueError("admission 与 MUD 独立复核的扩张许可不一致")
    approval_refs = _verify_approval_document(
        root,
        doc,
        expansion_requested=expansion,
        approval_status=str(derived["approval_status"]),
        contract_id=_text(admission.get("contract_id"), "identity.admission.contract_id"),
    )
    signature = _mapping(derived.get("signature"), "identity.derived.signature")
    binding = _mapping(
        derived.get("device_binding"), "identity.derived.device_binding"
    )
    lifecycle = _mapping(derived.get("lifecycle"), "identity.derived.lifecycle")
    package_refs = tuple(
        _hash_ref(contract_dir / name, root)
        for name in (
            "manifest.sha256",
            "admission.json",
            "evidence.json",
            "policy.mud.json",
            "policy.provenance.json",
            "policy.acl.json",
            "rollback.json",
        )
    )
    refs = (
        doc_ref,
        *package_refs,
        signature_ref,
        anchor_ref,
        certificate_ref,
        *approval_refs,
    )
    return (
        bool(conflicts),
        str(derived["origin"]),
        all(
            _bool(signature.get(key), f"identity.derived.signature.{key}")
            for key in (
                "verified",
                "trust_anchor_verified",
                "key_usage_digital_signature",
                "signer_binding_verified",
            )
        ),
        _bool(
            binding.get("verified"), "identity.derived.device_binding.verified"
        )
        and _bool(
            binding.get("certificate_chain_verified"),
            "identity.derived.device_binding.certificate_chain_verified",
        ),
        expansion,
        str(derived["approval_status"]),
        _bool(
            lifecycle.get("policy_expansion_allowed"),
            "identity.derived.lifecycle.policy_expansion_allowed",
        ),
        tuple(item for item in refs if item is not None),
        {
            "identity": doc,
            "admission": admission,
            "provenance": provenance,
            "contract_manifest_ref": package_refs[0],
            "acl_ref": acl_ref,
            "mud_ref": mud_ref,
        },
    )


def _load_security_evidence(
    root: Path, ref: str
) -> tuple[bool, bool, tuple[str, ...], dict[str, Any]]:
    doc, doc_ref = _load_json_doc(root, ref, "security")
    _schema_name(doc, _SECURITY_SCHEMA, "security")
    replay = _mapping(doc.get("policy_replay"), "security.policy_replay")
    rollback = _mapping(doc.get("rollback"), "security.rollback")
    refs: list[str] = [doc_ref]
    derived: dict[str, bool] = {}
    for name, item, mode in (
        ("policy_replay", replay, "replay"),
        ("rollback", rollback, "rollback"),
    ):
        command = _text(item.get("command"), f"security.{name}.command")
        raw_ref = _text(item.get("raw_ref"), f"security.{name}.raw_ref")
        raw, raw_hash_ref = _load_json_doc(
            root, raw_ref, f"security.{name}.raw_ref"
        )
        _schema_name(raw, _SECURITY_RUN_SCHEMA, f"security.{name}.raw")
        if raw.get("mode") != mode:
            raise ValueError(f"security.{name}.raw.mode 必须是 {mode}")
        if raw.get("command") != command:
            raise ValueError(f"security.{name}.command 与 raw 不一致")
        status = raw.get("status")
        if status not in {"success", "failed"}:
            raise ValueError(f"security.{name}.raw.status 必须是 success/failed")
        _text(raw.get("observed"), f"security.{name}.raw.observed")
        if mode == "replay":
            counts = _mapping(raw.get("counts"), "security.policy_replay.raw.counts")
            permit = _integer(
                counts.get("permit"), "security.policy_replay.raw.counts.permit", 0
            )
            deny = _integer(
                counts.get("deny"), "security.policy_replay.raw.counts.deny", 0
            )
            if permit + deny == 0:
                raise ValueError("security.policy_replay.raw.counts 未观测到任何规则")
            passed = status == "success"
        else:
            _integer(
                raw.get("removed_rules"),
                "security.rollback.raw.removed_rules",
                0,
            )
            invariant = _bool(
                raw.get("invariant_restored"),
                "security.rollback.raw.invariant_restored",
            )
            passed = status == "success" and invariant
        declared = _bool(item.get("passed"), f"security.{name}.passed")
        if declared != passed:
            raise ValueError(f"security.{name}.passed 与 raw 结果不一致")
        derived[mode] = passed
        refs.append(raw_hash_ref)
    return derived["replay"], derived["rollback"], tuple(refs), doc


def load_pass_gate_context(path: str | Path) -> PassGateContext:
    context_path = Path(path).resolve()
    data = _mapping(
        json.loads(context_path.read_text(encoding="utf-8")), "pass_gate_context"
    )
    _schema_name(data, _CONTEXT_SCHEMA, "pass_gate_context")
    root_ref = _text(data.get("evidence_root"), "evidence_root")
    evidence_root = _secure_path(
        context_path.parent,
        root_ref,
        "evidence_root",
        directory=True,
    )
    if "scenario_run_dirs" not in data or not isinstance(
        data.get("scenario_run_dirs"), list
    ):
        raise ValueError("scenario_run_dirs 必须显式提供")
    gate = _text(data.get("scenario_gate"), "scenario_gate")
    run_dirs: list[Path] = []
    for index, ref in enumerate(data["scenario_run_dirs"]):
        run_dirs.append(
            _secure_path(
                evidence_root,
                _text(ref, f"scenario_run_dirs[{index}]"),
                f"scenario_run_dirs[{index}]",
                directory=True,
            )
        )
    scenario_coverage = build_scenario_coverage_from_run_dirs(run_dirs, gate=gate)
    declared_coverage = data.get("scenario_coverage")
    if declared_coverage is not None and _coverage_status(declared_coverage) != scenario_coverage:
        raise ValueError("scenario_coverage 必须由 scenario_run_dirs 派生且逐字段一致")
    evidence = _mapping(data.get("evidence"), "evidence")
    artifact = _load_artifact_evidence(
        evidence_root, _text(evidence.get("artifact_manifest"), "evidence.artifact_manifest")
    )
    environment = _load_environment_evidence(
        evidence_root, _text(evidence.get("environment"), "evidence.environment")
    )
    stability = _load_stability_evidence(
        evidence_root, _text(evidence.get("stability"), "evidence.stability")
    )
    identity = _load_identity_evidence(
        evidence_root, _text(evidence.get("identity"), "evidence.identity")
    )
    security = _load_security_evidence(
        evidence_root, _text(evidence.get("security"), "evidence.security")
    )
    scenario_refs = tuple(
        _hash_ref(path / "card-run.json", evidence_root)
        for path in run_dirs
    )
    refs = {
        "artifact_integrity": artifact[3],
        "environment_fidelity": environment[3],
        "scenario_coverage": scenario_refs,
        "behavior_stability": stability[3],
        "identity_policy_source": identity[7],
        "deterministic_security_rollback": security[2],
    }
    gate_evidence = {
        "artifact_integrity": artifact[4],
        "environment_fidelity": environment[4],
        "scenario_coverage": {
            "derived": scenario_coverage.to_dict(),
            "run_dirs": [path.relative_to(evidence_root).as_posix() for path in run_dirs],
        },
        "behavior_stability": stability[4],
        "identity_policy_source": identity[8],
        "deterministic_security_rollback": security[3],
    }
    return PassGateContext(
        source_url=artifact[0],
        firmware_sha256=artifact[1],
        artifact_manifest_sha256=artifact[2],
        environment_fidelity=environment[0],
        userland_reached=environment[1],
        target_service_reachable=environment[2],
        scenario_coverage=scenario_coverage,
        stability_runs=stability[0],
        endpoint_jaccard=stability[1],
        key_service_stable=stability[2],
        identity_conflict=identity[0],
        policy_origin=identity[1],
        signature_verified=identity[2],
        device_binding_verified=identity[3],
        policy_expansion_requested=identity[4],
        approval_status=identity[5],
        lifecycle_expansion_allowed=identity[6],
        policy_replay_ok=security[0],
        rollback_ok=security[1],
        evidence_refs=refs,
        evidence_root=evidence_root.relative_to(context_path.parent).as_posix(),
        scenario_run_dirs=tuple(
            path.relative_to(evidence_root).as_posix() for path in run_dirs
        ),
        gate_evidence=gate_evidence,
    )


def _load_config(path: str | Path = BASELINE_PATH) -> PassGateConfig:
    raw = load_yaml(path).get("pass_v2", {})
    data = _mapping(raw, "pass_v2")
    required = data.get(
        "required_environment", ["firmae", "physical"]
    )
    if not isinstance(required, list) or not required:
        raise ValueError("pass_v2.required_environment 必须是非空 list")
    fidelity = tuple(EnvironmentFidelity(str(item)) for item in required)
    min_runs = data.get("min_stability_runs", 3)
    if isinstance(min_runs, bool) or not isinstance(min_runs, int) or min_runs < 1:
        raise ValueError("pass_v2.min_stability_runs 必须是正整数")
    return PassGateConfig(
        min_stability_runs=min_runs,
        min_endpoint_jaccard=_number(
            data.get("min_endpoint_jaccard", 0.85),
            "pass_v2.min_endpoint_jaccard",
            0.0,
            1.0,
        ),
        required_environment=fidelity,
        require_artifact_manifest=bool(
            data.get("require_artifact_manifest", True)
        ),
    )


def _status(
    gate_id: str,
    status: GateStatus,
    reasons: Sequence[str],
    evidence_refs: Sequence[str] = (),
) -> GateResult:
    return GateResult(
        gate_id=gate_id,
        status=status,
        reasons=tuple(reasons),
        evidence_refs=tuple(evidence_refs),
    )


def _gate_refs(context: PassGateContext, gate_id: str) -> tuple[str, ...]:
    return tuple(context.evidence_refs.get(gate_id, ()))


def _ref_digests(refs: Sequence[str]) -> set[str]:
    return {
        ref.rsplit("#sha256=", 1)[1]
        for ref in refs
        if "#sha256=" in ref and _SHA256.fullmatch(ref.rsplit("#sha256=", 1)[1])
    }


def _artifact_gate(
    context: PassGateContext, config: PassGateConfig
) -> GateResult:
    issues: list[str] = []
    refs = _gate_refs(context, "artifact_integrity")
    if not context.source_url.startswith(("http://", "https://")):
        issues.append("固件来源 URL 缺失或不是 http(s)")
    if not _SHA256.fullmatch(context.firmware_sha256):
        issues.append("固件 SHA-256 缺失或格式非法")
    if config.require_artifact_manifest and not _SHA256.fullmatch(
        context.artifact_manifest_sha256
    ):
        issues.append("制品 manifest SHA-256 缺失或格式非法")
    if not refs:
        issues.append("缺少固件与制品 manifest 的可追溯证据引用")
    digests = _ref_digests(refs)
    if _SHA256.fullmatch(context.firmware_sha256) and (
        context.firmware_sha256 not in digests
    ):
        issues.append("证据引用未绑定当前固件 SHA-256")
    if (
        config.require_artifact_manifest
        and _SHA256.fullmatch(context.artifact_manifest_sha256)
        and context.artifact_manifest_sha256 not in digests
    ):
        issues.append("证据引用未绑定当前制品 manifest SHA-256")
    if issues:
        return _status(
            "artifact_integrity", GateStatus.CONDITIONAL, issues, refs
        )
    return _status(
        "artifact_integrity",
        GateStatus.PASS,
        ("来源、固件哈希和制品 manifest 完整",),
        refs,
    )


def _environment_gate(
    context: PassGateContext, config: PassGateConfig
) -> GateResult:
    issues: list[str] = []
    refs = _gate_refs(context, "environment_fidelity")
    if context.environment_fidelity not in config.required_environment:
        issues.append(
            f"环境保真度 {context.environment_fidelity.value} 低于 Pass v2 最低要求"
        )
    if not context.userland_reached:
        issues.append("影子设备未进入用户态")
    if not context.target_service_reachable:
        issues.append("目标服务不可达")
    if not refs:
        issues.append("缺少用户态和目标服务可达性的可追溯证据")
    if issues:
        return _status(
            "environment_fidelity", GateStatus.CONDITIONAL, issues, refs
        )
    return _status(
        "environment_fidelity",
        GateStatus.PASS,
        ("用户态与目标服务可达",),
        refs,
    )


def _scenario_gate(
    context: PassGateContext,
) -> GateResult:
    coverage = context.scenario_coverage
    refs = _gate_refs(context, "scenario_coverage")
    if coverage.invalid_receipts:
        return _status(
            "scenario_coverage",
            GateStatus.REJECT,
            tuple(f"无效执行回执：{item}" for item in coverage.invalid_receipts),
            tuple(coverage.invalid_receipts),
        )
    required = set(coverage.required_card_ids)
    valid = set(coverage.valid_executed_card_ids)
    consistent = (
        not coverage.missing_card_ids
        and not coverage.not_ready_card_ids
        and required <= valid
    )
    if coverage.coverage_satisfied and not consistent:
        return _status(
            "scenario_coverage",
            GateStatus.REJECT,
            ("场景覆盖声明与必需/已执行/未就绪列表不一致",),
            refs,
        )
    issues: list[str] = []
    if coverage.not_ready_card_ids:
        issues.append(
            "场景尚未实现真实执行器：" + ", ".join(coverage.not_ready_card_ids)
        )
    if coverage.missing_card_ids:
        issues.append("缺少必需场景回执：" + ", ".join(coverage.missing_card_ids))
    if len(refs) < len(coverage.required_card_ids):
        issues.append(
            "场景回执证据引用数少于必需场景数，拒绝仅凭覆盖声明放行"
        )
    if not coverage.coverage_satisfied or not consistent or issues:
        if coverage.coverage_satisfied and len(refs) < len(
            coverage.required_card_ids
        ):
            return _status(
                "scenario_coverage", GateStatus.REJECT, issues, refs
            )
        return _status("scenario_coverage", GateStatus.CONDITIONAL, issues, refs)
    return _status(
        "scenario_coverage",
        GateStatus.PASS,
        (f"{coverage.gate} 必需场景均已有合法回执",),
        refs,
    )


def _stability_gate(
    context: PassGateContext, config: PassGateConfig
) -> GateResult:
    issues: list[str] = []
    refs = _gate_refs(context, "behavior_stability")
    if context.stability_runs < config.min_stability_runs:
        issues.append(
            f"独立重置次数 {context.stability_runs} < {config.min_stability_runs}"
        )
    if context.endpoint_jaccard < config.min_endpoint_jaccard:
        issues.append(
            f"端点 Jaccard={context.endpoint_jaccard:.3f} "
            f"< {config.min_endpoint_jaccard:.3f}"
        )
    if not context.key_service_stable:
        issues.append("关键服务在多次重置间不稳定")
    if not refs:
        issues.append("缺少三次独立重置的可追溯证据")
    if issues:
        return _status("behavior_stability", GateStatus.CONDITIONAL, issues, refs)
    return _status(
        "behavior_stability",
        GateStatus.PASS,
        ("三次独立重置与端点稳定性达到预注册阈值",),
        refs,
    )


def _identity_gate(context: PassGateContext) -> GateResult:
    refs = _gate_refs(context, "identity_policy_source")
    if context.identity_conflict:
        return _status(
            "identity_policy_source",
            GateStatus.REJECT,
            ("设备身份来源冲突",),
            refs,
        )
    if not context.policy_expansion_requested:
        if not refs:
            return _status(
                "identity_policy_source",
                GateStatus.CONDITIONAL,
                ("缺少身份与策略来源的可追溯证据",),
            )
        return _status(
            "identity_policy_source",
            GateStatus.PASS,
            ("策略未请求扩张权限",),
            refs,
        )
    if context.policy_origin == "manufacturer-mud":
        if not context.signature_verified:
            return _status(
                "identity_policy_source",
                GateStatus.REJECT,
                ("厂商 MUD 签名或信任链失败，禁止扩张",),
                refs,
            )
        if not context.device_binding_verified:
            return _status(
                "identity_policy_source",
                GateStatus.REJECT,
                ("厂商 MUD 未绑定可信设备证书，禁止扩张",),
                refs,
            )
        if not context.lifecycle_expansion_allowed:
            return _status(
                "identity_policy_source",
                GateStatus.CONDITIONAL,
                ("MUD 已到刷新/过期阶段，禁止扩张",),
                refs,
            )
        if not refs:
            return _status(
                "identity_policy_source",
                GateStatus.CONDITIONAL,
                ("缺少 MUD 信任链与设备绑定的可追溯证据",),
            )
        return _status(
            "identity_policy_source",
            GateStatus.PASS,
            ("厂商 MUD 签名、设备绑定和生命周期有效",),
            refs,
        )
    if context.policy_origin == "organization-policy":
        issues: list[str] = []
        if context.approval_status != "approved":
            issues.append("组织策略尚未人工批准")
        if not context.lifecycle_expansion_allowed:
            issues.append("组织策略生命周期不允许扩张")
        if not refs:
            issues.append("缺少组织策略审批和生命周期的可追溯证据")
        if issues:
            return _status(
                "identity_policy_source", GateStatus.CONDITIONAL, issues, refs
            )
        return _status(
            "identity_policy_source",
            GateStatus.PASS,
            ("组织策略已批准且生命周期允许扩张",),
            refs,
        )
    return _status(
        "identity_policy_source",
        GateStatus.CONDITIONAL,
        ("观测推荐策略不得自动扩张权限",),
        refs,
    )


def _critical_findings(result: ExposureResult) -> tuple[str, ...]:
    findings: list[str] = []
    for code, item in result.per_check.items():
        if (
            item.get("status") == "found"
            and item.get("severity") == "Critical"
            and item.get("level") in {"E1", "E2"}
        ):
            findings.append(f"{code}={item.get('level')}")
    return tuple(sorted(findings))


def _security_gate(result: ExposureResult, context: PassGateContext) -> GateResult:
    refs = _gate_refs(context, "deterministic_security_rollback")
    critical = _critical_findings(result)
    if critical or result.verdict is Verdict.REJECT:
        reasons = (
            tuple(f"Critical 实测发现：{item}" for item in critical)
            or ("原始敞口判定已为 reject",)
        )
        return _status(
            "deterministic_security_rollback", GateStatus.REJECT, reasons, refs
        )
    issues: list[str] = []
    blocking_found = sorted(
        code
        for code, item in result.per_check.items()
        if item.get("status") == "found"
        and item.get("pass_blocking", True) is not False
    )
    policy_controlled = sorted(
        code
        for code, item in result.per_check.items()
        if item.get("status") == "found"
        and item.get("pass_blocking") is False
    )
    if blocking_found:
        issues.append(
            "仍有硬门槛 found 项，不能保留 pass：" + ", ".join(blocking_found)
        )
    not_tested = sorted(
        code
        for code, item in result.per_check.items()
        if item.get("status") == "not_tested"
    )
    if not_tested:
        issues.append("仍有 not_tested 项：" + ", ".join(not_tested))
    if not context.policy_replay_ok:
        issues.append("策略回放未通过")
    if not context.rollback_ok:
        issues.append("策略回滚未通过")
    if not refs:
        issues.append("缺少策略回放与回滚的可追溯证据")
    if issues:
        return _status(
            "deterministic_security_rollback",
            GateStatus.CONDITIONAL,
            issues,
            refs,
        )
    reasons = ["无 Critical E1/E2，且策略回放和回滚成功"]
    if policy_controlled:
        reasons.append(
            "非阻断策略项已由回放/回滚成功约束：" + ", ".join(policy_controlled)
        )
    return _status(
        "deterministic_security_rollback",
        GateStatus.PASS,
        tuple(reasons),
        refs,
    )


def _evidence_level(
    evidence: Sequence[Evidence],
) -> EvidenceLevel | None:
    if not evidence:
        return None
    rank = {EvidenceLevel.E1: 3, EvidenceLevel.E2: 2, EvidenceLevel.E3: 1}
    return max((item.level for item in evidence), key=lambda item: rank[item])


def _coverage_ratio(status: CoverageStatus) -> float:
    if not status.required_card_ids:
        return 0.0
    valid = set(status.valid_executed_card_ids)
    return sum(card_id in valid for card_id in status.required_card_ids) / len(
        status.required_card_ids
    )


def _evaluate_loaded_context(
    result: ExposureResult,
    context: PassGateContext,
    evidence: Sequence[Evidence],
    *,
    config: PassGateConfig | None = None,
) -> PassGateResult:
    """内部纯逻辑评估。

    该函数不作为生产可信入口；生产调用必须使用
    :func:`evaluate_pass_gate_from_path`，从磁盘重新加载并校验全部证据。
    """
    cfg = config or _load_config()
    gates = (
        _artifact_gate(context, cfg),
        _environment_gate(context, cfg),
        _scenario_gate(context),
        _stability_gate(context, cfg),
        _identity_gate(context),
        _security_gate(result, context),
    )
    if any(gate.status is GateStatus.REJECT for gate in gates):
        verdict = Verdict.REJECT
    elif all(gate.status is GateStatus.PASS for gate in gates):
        verdict = Verdict.PASS
    else:
        verdict = Verdict.CONDITIONAL
    failures = tuple(
        f"{gate.gate_id}: {reason}"
        for gate in gates
        for reason in gate.reasons
        if gate.status is not GateStatus.PASS
    )
    return PassGateResult(
        coordinate=EvidenceCoordinate(
            evidence_level=_evidence_level(evidence),
            environment_fidelity=context.environment_fidelity,
            scenario_coverage=_coverage_ratio(context.scenario_coverage),
        ),
        gates=gates,
        verdict=verdict,
        reasons=failures,
    )


def evaluate_pass_gate_from_path(
    result: ExposureResult,
    context_path: str | Path,
    evidence: Sequence[Evidence],
    *,
    config: PassGateConfig | None = None,
) -> PassGateResult:
    """从已验证上下文文件加载并执行 Pass v2 六门槛。"""
    context = load_pass_gate_context(context_path)
    return _evaluate_loaded_context(result, context, evidence, config=config)


def _merge_pass_gate_result(
    result: ExposureResult, gate_result: PassGateResult
) -> ExposureResult:
    """仅供路径级生产入口调用，不暴露可注入伪造门槛的合并 API。"""
    if result.verdict is Verdict.REJECT or gate_result.verdict is Verdict.REJECT:
        verdict = Verdict.REJECT
    elif result.verdict is Verdict.PASS and gate_result.verdict is Verdict.PASS:
        verdict = Verdict.PASS
    else:
        verdict = Verdict.CONDITIONAL
    reasons = list(result.reasons)
    if gate_result.reasons:
        reasons.extend(f"Pass v2：{reason}" for reason in gate_result.reasons)
    return ExposureResult(
        exposure=result.exposure,
        assurance=result.assurance,
        verdict=verdict,
        confidence=result.confidence,
        reasons=reasons,
        per_check=dict(result.per_check),
    )


def evaluate_and_apply_pass_gate_from_path(
    result: ExposureResult,
    context_path: str | Path,
    evidence: Sequence[Evidence],
    *,
    config: PassGateConfig | None = None,
) -> tuple[ExposureResult, PassGateResult]:
    """从磁盘加载可信上下文，评估六门槛并返回最终判定与展示明细。"""
    gate_result = evaluate_pass_gate_from_path(
        result,
        context_path,
        evidence,
        config=config,
    )
    return _merge_pass_gate_result(result, gate_result), gate_result


def build_scenario_coverage_from_run_dirs(
    run_dirs: Sequence[str | Path], *, gate: str = "P0"
) -> CoverageStatus:
    cards = load_scenario_cards()
    matrix = build_coverage_matrix(cards)
    by_id = {card.card_id: card for card in cards}
    receipts = []
    invalid: list[str] = []
    for raw_dir in run_dirs:
        run_dir = Path(raw_dir)
        manifest_path = run_dir / "card-run.json"
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            card_id = _text(manifest.get("card_id"), "manifest.card_id")
            card = by_id[card_id]
            receipts.append(load_card_execution_receipt(card, run_dir))
        except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
            invalid.append(f"{run_dir.as_posix()}: {exc}")
    status = assess_card_execution(matrix, receipts, gate=gate)
    if not invalid:
        return status
    missing = status.missing_card_ids
    return CoverageStatus(
        gate=status.gate,
        required_card_ids=status.required_card_ids,
        valid_executed_card_ids=status.valid_executed_card_ids,
        missing_card_ids=missing,
        not_ready_card_ids=status.not_ready_card_ids,
        invalid_receipts=(*status.invalid_receipts, *invalid),
        coverage_satisfied=False,
    )
