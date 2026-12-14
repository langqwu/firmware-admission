"""批次固件报告：聚合判定、证据、同族候选与实物抽检计划。

输入是一份批次清单，单台风险结论仍由现有 ``assess_exposure`` 复算；
本模块只做归一化、一致性校验和报告组装，不定义第二套 verdict。
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Mapping, Sequence

from src.exposure import assess_exposure, load_checks
from src.outcomes import load_outcomes
from src.sampling import FamilyLink, SamplingCandidate, plan_sampling
from src.schema import Evidence, EvidenceLevel, Verdict

__all__ = ["build_batch_report", "main", "render_markdown"]

BATCH_SCHEMA = "firmware-admission.batch-report/1"
INPUT_SCHEMA = "firmware-admission.batch-input/1"
_LEVEL_RANK = {EvidenceLevel.E1: 3, EvidenceLevel.E2: 2, EvidenceLevel.E3: 1}
_FAMILY_LEVELS = {"confirmed", "likely", "possible"}


def _read_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"无法读取 JSON {path}: {exc}") from exc


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _resolve_ref(root: Path, value: Any, field: str) -> Path:
    raw = str(value or "").strip()
    if not raw:
        raise ValueError(f"{field} 不能为空")
    path = (root / raw).resolve()
    if not path.is_file():
        raise ValueError(f"{field} 不存在: {raw}")
    return path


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


def _load_evidence(
    path: Path,
    expected_firmware_id: str,
) -> tuple[list[Evidence], dict[str, Any]]:
    data = _read_json(path)
    items = data.get("evidence", []) if isinstance(data, Mapping) else data
    if not isinstance(items, list):
        raise ValueError(f"{path} 必须是 evidence 数组或含 evidence 字段的对象")
    document_firmware_id = (
        str(data.get("firmware_id") or "").strip()
        if isinstance(data, Mapping)
        else ""
    )
    item_firmware_ids = {
        str(item.get("firmware_id") or "").strip()
        for item in items
        if isinstance(item, Mapping)
    }
    if document_firmware_id:
        if document_firmware_id != expected_firmware_id:
            raise ValueError(
                f"{path}.firmware_id={document_firmware_id!r} 与 decision "
                f"{expected_firmware_id!r} 不一致"
            )
        normalized_firmware_id = document_firmware_id
    else:
        if item_firmware_ids != {expected_firmware_id}:
            raise ValueError(
                f"{path} 的 evidence.firmware_id={sorted(item_firmware_ids)} "
                f"与 decision {expected_firmware_id!r} 不一致"
            )
        normalized_firmware_id = expected_firmware_id
    evidence = [
        Evidence(
            id=item["id"],
            firmware_id=normalized_firmware_id,
            check_code=item["check_code"],
            level=item["level"],
            confidence=item["confidence"],
            raw_ref=item["raw_ref"],
            detail=item.get("detail", ""),
        )
        for item in items
        if isinstance(item, Mapping)
    ]
    if len(evidence) != len(items):
        raise ValueError(f"{path} 的 evidence 项必须都是对象")
    return evidence, {
        "document_firmware_id": document_firmware_id or None,
        "item_firmware_ids": sorted(item_firmware_ids),
    }


def _strongest_level(per_check: Mapping[str, Any]) -> EvidenceLevel | None:
    levels: list[EvidenceLevel] = []
    for raw in per_check.values():
        if not isinstance(raw, Mapping) or raw.get("status") != "found":
            continue
        value = raw.get("level")
        if value is not None:
            levels.append(EvidenceLevel(value))
    return max(levels, key=lambda item: _LEVEL_RANK[item]) if levels else None


def _family_links(
    path: Path,
    *,
    expected_anchor: str,
) -> tuple[dict[str, Any], tuple[FamilyLink, ...], list[dict[str, Any]]]:
    data = _read_json(path)
    if not isinstance(data, Mapping):
        raise ValueError(f"{path} 的同族结果必须是 JSON 对象")
    if data.get("anchor") != expected_anchor:
        raise ValueError(
            f"{path} 的同族锚点为 {data.get('anchor')!r}，"
            f"与 family_anchor_id={expected_anchor!r} 不一致"
        )
    raw_results = data.get("results")
    if not isinstance(raw_results, list):
        raise ValueError(f"{path}.results 必须是数组")
    links: list[FamilyLink] = []
    followups: list[dict[str, Any]] = []
    seen: set[str] = set()
    for index, item in enumerate(raw_results):
        if not isinstance(item, Mapping):
            raise ValueError(f"{path}.results[{index}] 必须是对象")
        firmware_id = str(item.get("firmware_id") or "").strip()
        level = str(item.get("level") or "").strip()
        if not firmware_id:
            raise ValueError(f"{path}.results[{index}].firmware_id 不能为空")
        if level not in _FAMILY_LEVELS:
            raise ValueError(f"{path}.results[{index}].level 非法: {level!r}")
        if firmware_id in seen:
            raise ValueError(f"{path}.results 中 firmware_id 重复: {firmware_id}")
        seen.add(firmware_id)
        links.append(FamilyLink(firmware_id, level))
        followups.append(
            {
                "firmware_id": firmware_id,
                "model": item.get("model"),
                "level": level,
                "action": item.get("action"),
                "evidence_refs": list(item.get("evidence_refs") or []),
            }
        )
    return data, tuple(links), followups


def _recorded_decision(
    path: Path,
) -> dict[str, Any]:
    data = _read_json(path)
    if not isinstance(data, Mapping):
        raise ValueError(f"{path} 的 decision 必须是 JSON 对象")
    firmware_id = str(data.get("firmware_id") or "").strip()
    if not firmware_id:
        raise ValueError(f"{path}.firmware_id 不能为空")
    try:
        Verdict(data.get("verdict"))
    except (TypeError, ValueError):
        raise ValueError(f"{path}.verdict 只接受 pass/conditional/reject") from None
    return dict(data)


def _procurement_metadata(root: Path, value: Any) -> dict[str, Any]:
    if value is None:
        return {
            "status": "not_provided",
            "source_ref": None,
            "source_sha256": None,
            "note": "未提供真实采购批次数据；批次规模和成本仅按输入字段计算。",
        }
    if not isinstance(value, Mapping):
        raise ValueError("procurement_data 必须是对象")
    status = str(value.get("status") or "")
    if status not in {"actual", "planning", "synthetic-example"}:
        raise ValueError(
            "procurement_data.status 只接受 actual/planning/synthetic-example"
        )
    source_ref = value.get("source_ref")
    source_path = None
    if source_ref:
        source_path = _resolve_ref(root, source_ref, "procurement_data.source_ref")
    elif status == "actual":
        raise ValueError("procurement_data.status=actual 时必须提供 source_ref")
    return {
        "status": status,
        "source_ref": str(source_ref) if source_ref else None,
        "source_sha256": _sha256(source_path) if source_path else None,
        "note": str(value.get("note") or ""),
    }


def _physical_samples(
    root: Path,
    items: Any,
    known_devices: Mapping[str, str],
    checks: Sequence[Any],
) -> list[dict[str, Any]]:
    if items is None:
        return []
    if not isinstance(items, list):
        raise ValueError("physical_samples 必须是数组")
    samples: list[dict[str, Any]] = []
    sample_ids: set[str] = set()
    for index, item in enumerate(items):
        prefix = f"physical_samples[{index}]"
        if not isinstance(item, Mapping):
            raise ValueError(f"{prefix} 必须是对象")
        sample_id = str(item.get("sample_id") or "").strip()
        device_id = str(item.get("device_id") or "").strip()
        if not sample_id or not device_id:
            raise ValueError(f"{prefix}.sample_id/device_id 不能为空")
        if sample_id in sample_ids:
            raise ValueError(f"physical sample_id 重复: {sample_id}")
        if device_id not in known_devices:
            raise ValueError(f"{prefix}.device_id 不在批次候选中: {device_id}")
        sample_ids.add(sample_id)
        expected_firmware_id = known_devices[device_id]
        decision_ref = item.get("decision_ref")
        outcomes_ref = item.get("outcomes_ref")
        if not decision_ref and not outcomes_ref:
            raise ValueError(f"{prefix} 必须提供 decision_ref 或 outcomes_ref")
        record: dict[str, Any] = {
            "sample_id": sample_id,
            "device_id": device_id,
            "firmware_id": expected_firmware_id,
            "verdict": None,
            "decision_ref": None,
            "decision_sha256": None,
            "outcomes_ref": None,
            "outcomes_sha256": None,
            "outcome_counts": None,
            "note": str(item.get("note") or ""),
        }
        if decision_ref:
            decision_path = _resolve_ref(
                root,
                decision_ref,
                f"{prefix}.decision_ref",
            )
            decision = _recorded_decision(decision_path)
            if decision["firmware_id"] != expected_firmware_id:
                raise ValueError(
                    f"{prefix}.decision.firmware_id={decision['firmware_id']!r} "
                    f"与候选设备 {expected_firmware_id!r} 不一致"
                )
            record.update(
                {
                    "verdict": decision["verdict"],
                    "decision_ref": str(decision_ref),
                    "decision_sha256": _sha256(decision_path),
                }
            )
        if outcomes_ref:
            outcomes_path = _resolve_ref(
                root,
                outcomes_ref,
                f"{prefix}.outcomes_ref",
            )
            document = load_outcomes(
                outcomes_path,
                expected_codes={item.code for item in checks},
                base_dir=Path(__file__).resolve().parents[1],
            )
            if document.firmware_id != expected_firmware_id:
                raise ValueError(
                    f"{prefix}.outcomes.firmware_id={document.firmware_id!r} "
                    f"与候选设备 {expected_firmware_id!r} 不一致"
                )
            counts = Counter(item.status for item in document.checks.values())
            record.update(
                {
                    "outcomes_ref": str(outcomes_ref),
                    "outcomes_sha256": _sha256(outcomes_path),
                    "outcome_counts": {
                        status: counts.get(status, 0)
                        for status in ("clear", "found", "not_tested")
                    },
                }
            )
        samples.append(record)
    return samples


def _device_candidate(
    root: Path,
    raw: Mapping[str, Any],
    index: int,
    checks: Sequence[Any],
) -> tuple[SamplingCandidate, dict[str, Any], list[dict[str, Any]]]:
    prefix = f"devices[{index}]"
    device_id = str(raw.get("device_id") or "").strip()
    family = str(raw.get("family") or "").strip()
    if not device_id or not family:
        raise ValueError(f"{prefix}.device_id/family 不能为空")

    decision_path = _resolve_ref(root, raw.get("decision_ref"), f"{prefix}.decision_ref")
    evidence_path = _resolve_ref(root, raw.get("evidence_ref"), f"{prefix}.evidence_ref")
    decision = _recorded_decision(decision_path)
    firmware_id = decision["firmware_id"]
    evidence, evidence_identity = _load_evidence(evidence_path, firmware_id)

    outcomes_ref = raw.get("outcomes_ref")
    outcomes_path = (
        _resolve_ref(root, outcomes_ref, f"{prefix}.outcomes_ref")
        if outcomes_ref
        else None
    )
    outcome_map = None
    if outcomes_path:
        document = load_outcomes(
            outcomes_path,
            expected_codes={item.code for item in checks},
            require_complete=True,
            base_dir=Path(__file__).resolve().parents[1],
        )
        if document.firmware_id != firmware_id:
            raise ValueError(f"{prefix} 的 outcomes.firmware_id 与 decision 不一致")
        outcome_map = document.status_map()

    result = assess_exposure(evidence, checks, outcome_map)
    recorded_verdict = Verdict(decision["verdict"])
    if recorded_verdict is not result.verdict:
        raise ValueError(
            f"{prefix} 的 decision.verdict={recorded_verdict.value}，"
            f"按 evidence/outcomes 复算为 {result.verdict.value}"
        )
    if decision.get("exposure") is not None:
        recorded_exposure = _ratio(decision["exposure"], f"{prefix}.decision.exposure")
        if abs(recorded_exposure - result.exposure) > 1e-9:
            raise ValueError(
                f"{prefix} 的 decision.exposure={recorded_exposure}，"
                f"按 evidence/outcomes 复算为 {result.exposure}"
            )

    family_anchor_id = str(raw.get("family_anchor_id") or firmware_id).strip()
    family_impact_ref = raw.get("family_impact_ref")
    links: tuple[FamilyLink, ...] = ()
    followups: list[dict[str, Any]] = []
    if family_impact_ref:
        family_path = _resolve_ref(
            root,
            family_impact_ref,
            f"{prefix}.family_impact_ref",
        )
        _, links, followups = _family_links(
            family_path,
            expected_anchor=family_anchor_id,
        )
        family_ref = str(family_impact_ref)
        family_sha = _sha256(family_path)
    else:
        family_ref = None
        family_sha = None

    contract_ref = raw.get("contract_ref")
    contract_path = (
        _resolve_ref(root, contract_ref, f"{prefix}.contract_ref")
        if contract_ref
        else None
    )
    candidate = SamplingCandidate(
        device_id=device_id,
        firmware_id=firmware_id,
        family=family,
        decision_ref=str(raw["decision_ref"]),
        decision_sha256=_sha256(decision_path),
        verdict=result.verdict,
        exposure=result.exposure,
        assurance=result.assurance,
        evidence_level=_strongest_level(result.per_check),
        scenario_sensitivity=_ratio(
            raw.get("scenario_sensitivity", 0.0),
            f"{prefix}.scenario_sensitivity",
        ),
        batch_size=_positive_int(raw.get("batch_size"), f"{prefix}.batch_size"),
        unit_cost=_positive_number(raw.get("unit_cost"), f"{prefix}.unit_cost"),
        family_candidates=links,
        per_check=result.per_check,
    )
    record = {
        "device_id": device_id,
        "firmware_id": firmware_id,
        "family": family,
        "family_anchor_id": family_anchor_id,
        "verdict": result.verdict.value,
        "confidence": result.confidence,
        "exposure": result.exposure,
        "assurance": result.assurance,
        "evidence_level": candidate.evidence_level.value if candidate.evidence_level else None,
        "decision_ref": str(raw["decision_ref"]),
        "decision_sha256": candidate.decision_sha256,
        "evidence_ref": str(raw["evidence_ref"]),
        "evidence_sha256": _sha256(evidence_path),
        "evidence_identity": evidence_identity,
        "outcomes_ref": str(outcomes_ref) if outcomes_ref else None,
        "outcomes_sha256": _sha256(outcomes_path) if outcomes_path else None,
        "family_impact_ref": family_ref,
        "family_impact_sha256": family_sha,
        "contract_ref": str(contract_ref) if contract_ref else None,
        "contract_sha256": _sha256(contract_path) if contract_path else None,
    }
    return candidate, record, followups


def build_batch_report(path: str | Path) -> dict[str, Any]:
    """读取批次清单并生成确定性结构化报告。"""

    source = Path(path).resolve()
    root = source.parent
    data = _read_json(source)
    if not isinstance(data, Mapping):
        raise ValueError("批次输入必须是 JSON 对象")
    if data.get("schema") != INPUT_SCHEMA:
        raise ValueError(f"批次输入必须使用 {INPUT_SCHEMA}")
    batch_id = str(data.get("batch_id") or "").strip()
    if not batch_id:
        raise ValueError("batch_id 不能为空")
    raw_devices = data.get("devices")
    if not isinstance(raw_devices, list) or not raw_devices:
        raise ValueError("devices 必须是非空数组")

    checks = load_checks()
    candidates: list[SamplingCandidate] = []
    devices: list[dict[str, Any]] = []
    family_followups: list[dict[str, Any]] = []
    seen: set[str] = set()
    for index, raw in enumerate(raw_devices):
        if not isinstance(raw, Mapping):
            raise ValueError(f"devices[{index}] 必须是对象")
        candidate, record, followups = _device_candidate(root, raw, index, checks)
        if candidate.device_id in seen:
            raise ValueError(f"device_id 重复: {candidate.device_id}")
        seen.add(candidate.device_id)
        candidates.append(candidate)
        devices.append(record)
        family_followups.extend(
            {
                "source_device_id": candidate.device_id,
                "source_firmware_id": candidate.firmware_id,
                **item,
            }
            for item in followups
        )

    capacity = data.get("sample_capacity")
    if capacity is not None:
        capacity = _positive_int(capacity, "sample_capacity")
    plan = plan_sampling(candidates, batch_id=batch_id, sample_capacity=capacity)
    by_id = {item["device_id"]: item for item in plan["order"]}
    for device in devices:
        sampling = by_id[device["device_id"]]
        device.update(
            {
                "priority_score": sampling["priority_score"],
                "rank": sampling["rank"],
                "selected": sampling["selected"],
                "risk_tags": sampling["risk_tags"],
                "sampling_reasons": sampling["reasons"],
                "sampling_uncertainty": sampling["uncertainty"],
                "cumulative_selected_cost": sampling.get("cumulative_selected_cost"),
            }
        )
    devices.sort(key=lambda item: item["rank"])

    procurement = _procurement_metadata(root, data.get("procurement_data"))
    samples = _physical_samples(
        root,
        data.get("physical_samples"),
        {item.device_id: item.firmware_id for item in candidates},
        checks,
    )
    sampled_ids = {item["device_id"] for item in samples}
    required = set(plan["selected"])
    missing_samples = sorted(required - sampled_ids)
    physical_status = (
        "not_provided"
        if not samples
        else ("complete" if not missing_samples else "partial")
    )
    verdict_counts = Counter(item["verdict"] for item in devices)
    report = {
        "schema": BATCH_SCHEMA,
        "batch_id": batch_id,
        "input": {
            "ref": source.name,
            "sha256": _sha256(source),
            "procurement_data": procurement,
        },
        "summary": {
            "device_count": len(devices),
            "total_units": sum(item.batch_size for item in candidates),
            "verdicts": {
                verdict.value: verdict_counts.get(verdict.value, 0)
                for verdict in Verdict
            },
            "selected_count": len(plan["selected"]),
            "family_followup_count": len(family_followups),
            "physical_sample_status": physical_status,
        },
        "devices": devices,
        "family_followups": family_followups,
        "sampling_plan": plan,
        "physical_sampling": {
            "status": physical_status,
            "required_device_ids": plan["selected"],
            "missing_device_ids": missing_samples,
            "results": samples,
            "boundary": "未提供的实物结果保持为空，不从固件判定推断。",
        },
        "uncertainty": [
            "批次报告复用单台 verdict 和同族候选，不替代逐台运行验证。",
            "采样品排序不是统计抽样引擎，不报告置信区间或总体检出率。",
            "physical_sampling 只汇总显式提供的实物结果，不推断未执行项目。",
        ],
    }
    if procurement["status"] != "actual":
        report["uncertainty"].append(
            "采购批次规模或单台成本不是 actual 实测来源，不能写成真实批次成本。"
        )
    if not samples:
        report["uncertainty"].append("本批次尚未提供任何实物抽样结果。")
    return report


def _cell(value: Any) -> str:
    return str(value or "").replace("|", "\\|").replace("\n", " ")


def render_markdown(report: Mapping[str, Any]) -> str:
    """把批次报告渲染为人可读摘要；JSON 仍是权威产物。"""

    summary = report["summary"]
    procurement = report["input"]["procurement_data"]
    lines = [
        f"# 批次入网体检报告：{_cell(report['batch_id'])}",
        "",
        "## 汇总",
        "",
        f"- 候选设备：{summary['device_count']}",
        f"- 覆盖台数：{summary['total_units']}",
        f"- 判定分布：{_cell(summary['verdicts'])}",
        f"- 建议抽检：{summary['selected_count']}",
        f"- 同族复测候选：{summary['family_followup_count']}",
        f"- 采购数据状态：{_cell(procurement['status'])}",
        "",
        "## 逐台结论",
        "",
        "| 顺序 | 设备 | 型号族 | 判定 | 证据等级 | 抽检 | 优先分 |",
        "|---:|---|---|---|---|---|---:|",
    ]
    for item in report["devices"]:
        lines.append(
            f"| {item['rank']} | {_cell(item['device_id'])} | "
            f"{_cell(item['family'])} | {_cell(item['verdict'])} | "
            f"{_cell(item['evidence_level'] or '无')} | "
            f"{'是' if item['selected'] else '否'} | {item['priority_score']:.6f} |"
        )
    lines += ["", "## 同族复测候选", ""]
    if report["family_followups"]:
        for item in report["family_followups"]:
            lines.append(
                f"- {_cell(item['source_device_id'])} → "
                f"{_cell(item['firmware_id'])} / {_cell(item.get('model'))}："
                f"{_cell(item['level'])}，{_cell(item.get('action'))}"
            )
    else:
        lines.append("- 本批次没有可用的同族影响候选。")
    sampling = report["physical_sampling"]
    lines += [
        "",
        "## 实物抽样",
        "",
        f"- 状态：{_cell(sampling['status'])}",
        f"- 已提供：{len(sampling['results'])}",
        f"- 尚缺：{_cell(', '.join(sampling['missing_device_ids']) or '无')}",
        "",
        "## 口径限制",
        "",
    ]
    lines.extend(f"- {_cell(item)}" for item in report["uncertainty"])
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="批次固件入网体检报告")
    parser.add_argument("input", help="批次输入 JSON")
    parser.add_argument("--output", required=True, help="结构化批次报告 JSON")
    parser.add_argument("--markdown-output", default=None, help="可选 Markdown 摘要")
    args = parser.parse_args(argv)
    try:
        report = build_batch_report(args.input)
    except (OSError, KeyError, TypeError, ValueError) as exc:
        print(f"批次报告失败: {exc}", file=sys.stderr)
        return 2
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    if args.markdown_output:
        markdown = Path(args.markdown_output)
        markdown.parent.mkdir(parents=True, exist_ok=True)
        markdown.write_text(render_markdown(report), encoding="utf-8", newline="\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
