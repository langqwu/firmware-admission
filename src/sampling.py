"""批次实物抽检优先级：复用判定、证据与同族结果生成确定性排序。

该模块只回答“先抽谁、为什么、覆盖了哪些批次族”，不是统计抽样引擎。
所有输入必须来自已有判定或同族产物；缺失信号会进入 uncertainty，而不是猜值。
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Sequence

from src.schema import EvidenceLevel, Verdict

__all__ = [
    "FamilyLink",
    "SamplingCandidate",
    "load_sampling_batch",
    "plan_sampling",
]

_VERDICT_WEIGHT = {
    Verdict.REJECT: 1.0,
    Verdict.CONDITIONAL: 0.6,
    Verdict.PASS: 0.2,
}
_LEVEL_WEIGHT = {
    EvidenceLevel.E1: 1.0,
    EvidenceLevel.E2: 2.0 / 3.0,
    EvidenceLevel.E3: 1.0 / 3.0,
}
_FAMILY_WEIGHT = {"confirmed": 1.0, "likely": 0.75, "possible": 0.5}
_WEIGHTS = {
    "verdict": 0.25,
    "exposure": 0.25,
    "evidence_gap": 0.15,
    "family": 0.15,
    "scenario_sensitivity": 0.10,
    "evidence_strength": 0.05,
    "batch_scale": 0.05,
}
_RISK_TAGS = {
    "CRED": "default-credential",
    "UNAUTH": "management-exposure",
    "EGRESS": "unregistered-egress",
}


@dataclass(frozen=True)
class FamilyLink:
    firmware_id: str
    level: str


@dataclass(frozen=True)
class SamplingCandidate:
    device_id: str
    firmware_id: str
    family: str | None
    decision_ref: str | None
    decision_sha256: str | None
    verdict: Verdict
    exposure: float
    assurance: float
    evidence_level: EvidenceLevel | None
    scenario_sensitivity: float
    batch_size: int
    unit_cost: float
    family_candidates: tuple[FamilyLink, ...]
    per_check: Mapping[str, Any]


def _ratio(value: Any, field: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{field} 必须是 [0.0, 1.0] 内的数值")
    number = float(value)
    if not 0.0 <= number <= 1.0:
        raise ValueError(f"{field} 必须在 [0.0, 1.0]，收到 {number}")
    return number


def _positive_int(value: Any, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValueError(f"{field} 必须是正整数")
    return value


def _positive_number(value: Any, field: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{field} 必须是正数")
    number = float(value)
    if number <= 0:
        raise ValueError(f"{field} 必须大于 0")
    return number


def _enum_value(value: Any, enum_type: type[Verdict] | type[EvidenceLevel], field: str):
    try:
        return enum_type(value)
    except (TypeError, ValueError):
        allowed = ", ".join(item.value for item in enum_type)
        raise ValueError(f"{field} 只接受 {allowed}") from None


def _parse_family_links(value: Any, field: str) -> tuple[FamilyLink, ...]:
    if value is None:
        return ()
    if not isinstance(value, list):
        raise ValueError(f"{field} 必须是数组")
    links: list[FamilyLink] = []
    seen: set[str] = set()
    for index, item in enumerate(value):
        if not isinstance(item, Mapping):
            raise ValueError(f"{field}[{index}] 必须是对象")
        firmware_id = str(item.get("firmware_id") or "").strip()
        level = str(item.get("level") or "").strip()
        if not firmware_id:
            raise ValueError(f"{field}[{index}].firmware_id 不能为空")
        if level not in _FAMILY_WEIGHT:
            raise ValueError(f"{field}[{index}].level 只接受 confirmed/likely/possible")
        if firmware_id in seen:
            raise ValueError(f"{field} 中 firmware_id 重复: {firmware_id}")
        seen.add(firmware_id)
        links.append(FamilyLink(firmware_id, level))
    return tuple(links)


def _parse_candidate(item: Mapping[str, Any], index: int, root: Path) -> SamplingCandidate:
    prefix = f"candidates[{index}]"
    per_check = item.get("per_check") or {}
    if not isinstance(per_check, Mapping):
        raise ValueError(f"{prefix}.per_check 必须是对象")
    raw_level = item.get("evidence_level")
    level = (
        _enum_value(raw_level, EvidenceLevel, f"{prefix}.evidence_level")
        if raw_level is not None
        else None
    )
    source_path = item.get("decision_ref") or item.get("source_ref")
    decision_ref = None
    decision_sha256 = None
    if source_path is not None:
        decision_ref = str(source_path)
        ref = (root / decision_ref).resolve()
        if not ref.is_file():
            raise ValueError(f"{prefix}.decision_ref/source_ref 不存在: {source_path}")
        decision_sha256 = hashlib.sha256(ref.read_bytes()).hexdigest()
    return SamplingCandidate(
        device_id=str(item.get("device_id") or "").strip(),
        firmware_id=str(item.get("firmware_id") or "").strip(),
        family=(str(item["family"]).strip() if item.get("family") else None),
        decision_ref=decision_ref,
        decision_sha256=decision_sha256,
        verdict=_enum_value(item.get("verdict"), Verdict, f"{prefix}.verdict"),
        exposure=_ratio(item.get("exposure"), f"{prefix}.exposure"),
        assurance=_ratio(item.get("assurance"), f"{prefix}.assurance"),
        evidence_level=level,
        scenario_sensitivity=_ratio(
            item.get("scenario_sensitivity", 0.0),
            f"{prefix}.scenario_sensitivity",
        ),
        batch_size=_positive_int(item.get("batch_size", 1), f"{prefix}.batch_size"),
        unit_cost=_positive_number(item.get("unit_cost", 1.0), f"{prefix}.unit_cost"),
        family_candidates=_parse_family_links(
            item.get("family_candidates"),
            f"{prefix}.family_candidates",
        ),
        per_check=dict(per_check),
    )


def load_sampling_batch(path: str | Path) -> tuple[str, int | None, list[SamplingCandidate]]:
    """读取批次 JSON；相对 source_ref 以 JSON 所在目录解析。"""

    source = Path(path)
    root = source.resolve().parent
    data = json.loads(source.read_text(encoding="utf-8"))
    if not isinstance(data, Mapping):
        raise ValueError("抽样输入必须是 JSON 对象")
    items = data.get("candidates")
    if not isinstance(items, list) or not items:
        raise ValueError("candidates 必须是非空数组")
    candidates = []
    seen: set[str] = set()
    for index, item in enumerate(items):
        if not isinstance(item, Mapping):
            raise ValueError(f"candidates[{index}] 必须是对象")
        candidate = _parse_candidate(item, index, root)
        if not candidate.device_id or not candidate.firmware_id:
            raise ValueError(f"candidates[{index}] 的 device_id/firmware_id 不能为空")
        if candidate.device_id in seen:
            raise ValueError(f"device_id 重复: {candidate.device_id}")
        seen.add(candidate.device_id)
        candidates.append(candidate)
    capacity = data.get("sample_capacity")
    if capacity is not None:
        capacity = _positive_int(capacity, "sample_capacity")
    batch_id = str(data.get("batch_id") or source.stem).strip()
    return batch_id, capacity, candidates


def _risk_tags(candidate: SamplingCandidate) -> list[str]:
    tags: set[str] = set()
    for code, item in candidate.per_check.items():
        if not isinstance(item, Mapping) or item.get("status") != "found":
            continue
        category = str(code).split("_", 1)[0].upper()
        tags.add(_RISK_TAGS.get(category, category.lower()))
    if candidate.family_candidates:
        tags.add("family-candidate")
    if candidate.scenario_sensitivity >= 2.0 / 3.0:
        tags.add("sensitive-scenario")
    return sorted(tags)


def _score(
    candidate: SamplingCandidate,
    max_batch_size: int,
) -> tuple[float, dict[str, float], list[str], list[str]]:
    family_risk = max(
        (_FAMILY_WEIGHT[item.level] for item in candidate.family_candidates),
        default=0.0,
    )
    evidence_strength = (
        _LEVEL_WEIGHT[candidate.evidence_level]
        if candidate.evidence_level is not None
        else 0.0
    )
    batch_scale = (
        math.log1p(candidate.batch_size) / math.log1p(max_batch_size)
        if max_batch_size > 1
        else 1.0
    )
    components = {
        "verdict": _VERDICT_WEIGHT[candidate.verdict],
        "exposure": candidate.exposure,
        "evidence_gap": 1.0 - candidate.assurance,
        "family": family_risk,
        "scenario_sensitivity": candidate.scenario_sensitivity,
        "evidence_strength": evidence_strength,
        "batch_scale": batch_scale,
    }
    score = sum(_WEIGHTS[key] * value for key, value in components.items())
    reasons = [f"判定为 {candidate.verdict.value}，敞口 {candidate.exposure:.3f}"]
    if candidate.assurance < 0.6:
        reasons.append(f"证据保障度仅 {candidate.assurance:.3f}，需要实物补证")
    if candidate.family_candidates:
        best = max(candidate.family_candidates, key=lambda item: _FAMILY_WEIGHT[item.level])
        reasons.append(f"同族最高候选等级为 {best.level}")
    if candidate.scenario_sensitivity > 0:
        reasons.append(f"场景敏感度 {candidate.scenario_sensitivity:.2f}")
    if candidate.evidence_level is not None:
        reasons.append(f"最强证据等级为 {candidate.evidence_level.value}")
    uncertainty = []
    if candidate.evidence_level is None:
        uncertainty.append("no-evidence-level")
    if candidate.decision_ref is None:
        uncertainty.append("no-decision-ref")
    if candidate.assurance < 0.6:
        uncertainty.append("low-assurance")
    if not candidate.family_candidates:
        uncertainty.append("no-family-result")
    if candidate.scenario_sensitivity == 0:
        uncertainty.append("scenario-sensitivity-not-provided")
    return round(score, 6), components, reasons, uncertainty


def _ordered_records(candidates: Sequence[SamplingCandidate]) -> list[dict[str, Any]]:
    max_batch = max(item.batch_size for item in candidates)
    records = []
    for candidate in candidates:
        score, components, reasons, uncertainty = _score(candidate, max_batch)
        records.append(
            {
                "device_id": candidate.device_id,
                "firmware_id": candidate.firmware_id,
                "family": candidate.family or candidate.firmware_id,
                "decision_ref": candidate.decision_ref,
                "decision_sha256": candidate.decision_sha256,
                "verdict": candidate.verdict.value,
                "priority_score": score,
                "components": {key: round(value, 6) for key, value in components.items()},
                "risk_tags": _risk_tags(candidate),
                "reasons": reasons,
                "uncertainty": uncertainty,
                "batch_size": candidate.batch_size,
                "unit_cost": candidate.unit_cost,
            }
        )
    records.sort(
        key=lambda item: (
            -item["priority_score"],
            -item["batch_size"],
            item["unit_cost"],
            item["device_id"],
        )
    )
    for rank, record in enumerate(records, 1):
        record["rank"] = rank
    return records


def _select_for_coverage(
    records: Sequence[dict[str, Any]],
    candidates: Mapping[str, SamplingCandidate],
    capacity: int | None,
) -> list[dict[str, Any]]:
    limit = len(records) if capacity is None else min(capacity, len(records))
    selected: list[dict[str, Any]] = []
    seen_strata: set[str] = set()
    for record in records:
        stratum = str(record["family"])
        if stratum not in seen_strata:
            selected.append(record)
            seen_strata.add(stratum)
            if len(selected) == limit:
                break
    chosen = {item["device_id"] for item in selected}
    for record in records:
        if len(selected) == limit:
            break
        if record["device_id"] not in chosen:
            selected.append(record)
            chosen.add(record["device_id"])
    selected.sort(key=lambda item: item["rank"])
    current_cost = 0.0
    for record in selected:
        candidate = candidates[record["device_id"]]
        current_cost += candidate.unit_cost
        record["cumulative_selected_cost"] = round(current_cost, 6)
    return selected


def _coverage(
    records: Sequence[dict[str, Any]],
    selected: Sequence[dict[str, Any]],
) -> dict[str, Any]:
    all_strata = {str(item["family"]) for item in records}
    selected_strata = {str(item["family"]) for item in selected}
    high_risk = {
        str(item["family"])
        for item in records
        if item["verdict"] == "reject" or "family-candidate" in item["risk_tags"]
    }
    all_units = sum(int(item["batch_size"]) for item in records)
    selected_units = sum(int(item["batch_size"]) for item in selected)
    return {
        "selected_count": len(selected),
        "candidate_count": len(records),
        "selected_units": selected_units,
        "candidate_units": all_units,
        "unit_ratio": round(selected_units / all_units, 6) if all_units else 0.0,
        "covered_families": sorted(selected_strata),
        "uncovered_families": sorted(all_strata - selected_strata),
        "high_risk_families": sorted(high_risk),
        "high_risk_covered": sorted(high_risk & selected_strata),
    }


def plan_sampling(
    candidates: Sequence[SamplingCandidate],
    *,
    batch_id: str,
    sample_capacity: int | None = None,
) -> dict[str, Any]:
    """生成可解释的抽检顺序；容量内优先覆盖不同批次族，再补高风险项。"""

    items = list(candidates)
    if not items:
        raise ValueError("candidates 不能为空")
    if len({item.device_id for item in items}) != len(items):
        raise ValueError("device_id 不能重复")
    order = _ordered_records(items)
    by_id = {item.device_id: item for item in items}
    selected = _select_for_coverage(order, by_id, sample_capacity)
    selected_ids = {item["device_id"] for item in selected}
    for record in order:
        record["selected"] = record["device_id"] in selected_ids
    return {
        "schema": "firmware-admission.sampling-plan/1",
        "batch_id": batch_id,
        "method": {
            "name": "deterministic-risk-coverage",
            "weights": _WEIGHTS,
            "selection": "family-coverage-first-then-priority",
            "statistical_confidence_interval": None,
        },
        "order": order,
        "selected": [item["device_id"] for item in selected],
        "coverage": _coverage(order, selected),
        "cost": {
            "selected": round(sum(item["unit_cost"] for item in selected), 6),
            "full_order": round(sum(item.unit_cost for item in items), 6),
        },
        "uncertainty": [
            "该结果仅用于实物抽检和复测排序，不替代逐台运行验证",
            "未提供统计抽样设计，不报告置信区间或总体检出率",
            "同族结果只作优先级线索，不改变单台 verdict 或证据等级",
        ],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="批次实物抽检优先级")
    parser.add_argument("input", help="候选判定与抽样因素 JSON")
    parser.add_argument("--sample-capacity", type=int, default=None)
    parser.add_argument("--output", default=None)
    args = parser.parse_args(argv)
    try:
        batch_id, capacity, candidates = load_sampling_batch(args.input)
        requested = args.sample_capacity if args.sample_capacity is not None else capacity
        if requested is not None:
            requested = _positive_int(requested, "sample_capacity")
        payload = plan_sampling(
            candidates,
            batch_id=batch_id,
            sample_capacity=requested,
        )
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"抽检计划失败: {exc}", file=sys.stderr)
        return 2
    text = json.dumps(payload, ensure_ascii=False, indent=2)
    if args.output:
        output = Path(args.output)
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(text + "\n", encoding="utf-8")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
