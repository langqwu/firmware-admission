"""MaaS E3 盲测集批量调用、缓存与统计。

规则基线把静态规则选出的 candidate 记为 support、同源 control 记为 reject。
评测中的部署口径只让经过严格 JSON 与逐字引用校验的 AI reject 删除 candidate，
不能补回 control；uncertain 保留原 candidate。
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import math
import random
import statistics
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

from src.ai_review import (
    AIReviewInput,
    AIReviewResult,
    MaaSReviewer,
    load_maas_config,
    write_trace,
)

__all__ = [
    "EvalItem",
    "LockedPredictionRow",
    "PredictionRow",
    "build_locked_prediction_row",
    "build_prediction_row",
    "deduplicate_rows",
    "evaluate_rows",
    "load_baseline_keys",
    "load_eval_items",
    "load_labels",
    "load_locked_predictions",
    "load_prediction_lock",
    "main",
    "mcnemar_exact",
    "prediction_from_dict",
    "prediction_from_locked",
    "run_eval",
    "run_locked_eval",
    "run_predictions",
    "select_evenly_spaced",
    "write_prediction_lock",
    "wilson_interval",
]

_DECISIONS = frozenset({"support", "reject", "uncertain"})
_LABELS = frozenset({"support", "reject", "uncertain"})
_BOOTSTRAP_SEED = 20261209


@dataclass(frozen=True)
class EvalItem:
    evidence_id: str
    firmware_id: str
    check_code: str
    raw_ref: str
    snippet: str
    context: str

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> EvalItem:
        fields = {
            name: str(raw.get(name, "")).strip()
            for name in (
                "evidence_id",
                "firmware_id",
                "check_code",
                "raw_ref",
                "snippet",
                "context",
            )
        }
        missing = [name for name, value in fields.items() if not value]
        if missing:
            raise ValueError(f"评测项缺少非空字段: {missing}")
        return cls(**fields)

    def review_input(self) -> AIReviewInput:
        return AIReviewInput(
            evidence_id=self.evidence_id,
            check_code=self.check_code,
            raw_ref=self.raw_ref,
            snippet=self.snippet,
            context=self.context,
        )


@dataclass(frozen=True)
class LockedPredictionRow:
    evidence_id: str
    firmware_id: str
    check_code: str
    raw_ref: str
    snippet: str
    baseline_decision: str
    ai_decision: str
    final_decision: str
    accepted: bool
    schema_valid: bool
    quote_verified: bool
    latency_ms: int
    usage: dict[str, int]
    request_id: str
    input_sha256: str
    error: str

    @property
    def deployment_decision(self) -> str:
        if (
            self.baseline_decision == "support"
            and self.accepted
            and self.ai_decision == "reject"
        ):
            return "reject"
        return self.baseline_decision

    def to_dict(self) -> dict[str, Any]:
        return {
            "evidence_id": self.evidence_id,
            "firmware_id": self.firmware_id,
            "check_code": self.check_code,
            "raw_ref": self.raw_ref,
            "snippet": self.snippet,
            "baseline_decision": self.baseline_decision,
            "ai_decision": self.ai_decision,
            "final_decision": self.final_decision,
            "accepted": self.accepted,
            "schema_valid": self.schema_valid,
            "quote_verified": self.quote_verified,
            "latency_ms": self.latency_ms,
            "usage": dict(self.usage),
            "request_id": self.request_id,
            "input_sha256": self.input_sha256,
            "error": self.error,
        }


@dataclass(frozen=True)
class PredictionRow:
    evidence_id: str
    firmware_id: str
    check_code: str
    raw_ref: str
    snippet: str
    gold_label: str
    baseline_decision: str
    ai_decision: str
    final_decision: str
    accepted: bool
    schema_valid: bool
    quote_verified: bool
    latency_ms: int
    usage: dict[str, int]
    request_id: str
    input_sha256: str
    error: str

    @property
    def deployment_decision(self) -> str:
        """AI 默认只建议删除；uncertain 和 support 均保留规则 candidate。"""
        if (
            self.baseline_decision == "support"
            and self.accepted
            and self.ai_decision == "reject"
        ):
            return "reject"
        return self.baseline_decision

    def to_dict(self) -> dict[str, Any]:
        return {
            "evidence_id": self.evidence_id,
            "firmware_id": self.firmware_id,
            "check_code": self.check_code,
            "raw_ref": self.raw_ref,
            "snippet": self.snippet,
            "gold_label": self.gold_label,
            "baseline_decision": self.baseline_decision,
            "ai_decision": self.ai_decision,
            "final_decision": self.final_decision,
            "accepted": self.accepted,
            "schema_valid": self.schema_valid,
            "quote_verified": self.quote_verified,
            "latency_ms": self.latency_ms,
            "usage": dict(self.usage),
            "request_id": self.request_id,
            "input_sha256": self.input_sha256,
            "error": self.error,
        }


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            value = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"{path}:{line_number}: 非法 JSON") from exc
        if not isinstance(value, dict):
            raise ValueError(f"{path}:{line_number}: 根节点必须是对象")
        rows.append(value)
    return rows


def load_eval_items(path: str | Path) -> list[EvalItem]:
    rows = [EvalItem.from_dict(raw) for raw in _read_jsonl(Path(path))]
    ids = [row.evidence_id for row in rows]
    duplicates = sorted({value for value in ids if ids.count(value) > 1})
    if duplicates:
        raise ValueError(f"评测集 evidence_id 重复: {duplicates[:5]}")
    return rows


def load_labels(path: str | Path) -> dict[str, str]:
    with Path(path).open("r", encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    labels: dict[str, str] = {}
    for index, row in enumerate(rows, 2):
        evidence_id = str(row.get("evidence_id", "")).strip()
        label = str(row.get("label", "")).strip()
        if not evidence_id:
            raise ValueError(f"{path}:{index}: evidence_id 为空")
        if evidence_id in labels:
            raise ValueError(f"{path}:{index}: evidence_id 重复 {evidence_id}")
        if label not in _LABELS:
            raise ValueError(f"{path}:{index}: 标签未完成或非法 {label!r}")
        labels[evidence_id] = label
    return labels


def load_baseline_keys(manifest_path: str | Path) -> set[tuple[str, str, str]]:
    """从 S2 构建清单的源 evidence 恢复静态规则 candidate 身份。"""
    manifest = json.loads(Path(manifest_path).read_text(encoding="utf-8"))
    source_files = manifest.get("source_files", [])
    if not isinstance(source_files, list) or not source_files:
        raise ValueError("S2 清单缺少 source_files")
    keys: set[tuple[str, str, str]] = set()
    for source in source_files:
        data = json.loads(Path(str(source)).read_text(encoding="utf-8"))
        items = data.get("evidence", []) if isinstance(data, dict) else []
        for item in items:
            if item.get("level") != "E3":
                continue
            keys.add(
                (
                    str(item["firmware_id"]),
                    str(item["check_code"]),
                    str(item["raw_ref"]),
                )
            )
    return keys


def build_locked_prediction_row(
    item: EvalItem,
    result: AIReviewResult,
    baseline_support: bool,
) -> LockedPredictionRow:
    if result.decision not in _DECISIONS:
        raise ValueError("AI decision 非法")
    baseline = "support" if baseline_support else "reject"
    if not baseline_support:
        final = "reject"
    elif not result.accepted:
        final = "uncertain"
    else:
        final = result.decision
    return LockedPredictionRow(
        evidence_id=item.evidence_id,
        firmware_id=item.firmware_id,
        check_code=item.check_code,
        raw_ref=item.raw_ref,
        snippet=item.snippet,
        baseline_decision=baseline,
        ai_decision=result.decision,
        final_decision=final,
        accepted=result.accepted,
        schema_valid=result.schema_valid,
        quote_verified=result.quote_verified,
        latency_ms=result.latency_ms,
        usage=dict(result.usage),
        request_id=result.request_id,
        input_sha256=result.input_sha256,
        error=result.error,
    )


def prediction_from_locked(
    row: LockedPredictionRow,
    gold_label: str,
) -> PredictionRow:
    if gold_label not in _LABELS:
        raise ValueError("gold_label 非法")
    return PredictionRow(
        evidence_id=row.evidence_id,
        firmware_id=row.firmware_id,
        check_code=row.check_code,
        raw_ref=row.raw_ref,
        snippet=row.snippet,
        gold_label=gold_label,
        baseline_decision=row.baseline_decision,
        ai_decision=row.ai_decision,
        final_decision=row.final_decision,
        accepted=row.accepted,
        schema_valid=row.schema_valid,
        quote_verified=row.quote_verified,
        latency_ms=row.latency_ms,
        usage=dict(row.usage),
        request_id=row.request_id,
        input_sha256=row.input_sha256,
        error=row.error,
    )


def build_prediction_row(
    item: EvalItem,
    gold_label: str,
    result: AIReviewResult,
    baseline_support: bool,
) -> PredictionRow:
    return prediction_from_locked(
        build_locked_prediction_row(item, result, baseline_support),
        gold_label,
    )


def prediction_from_dict(raw: Mapping[str, Any]) -> PredictionRow:
    for field in ("baseline_decision", "ai_decision", "final_decision"):
        if raw.get(field) not in _DECISIONS:
            raise ValueError(f"{field} 非法")
    if raw.get("gold_label") not in _LABELS:
        raise ValueError("gold_label 非法")
    for field in ("accepted", "schema_valid", "quote_verified"):
        if not isinstance(raw.get(field), bool):
            raise ValueError(f"{field} 必须是 bool")
    usage = raw.get("usage", {})
    if not isinstance(usage, dict):
        raise ValueError("usage 必须是对象")
    return PredictionRow(
        evidence_id=str(raw["evidence_id"]),
        firmware_id=str(raw["firmware_id"]),
        check_code=str(raw["check_code"]),
        raw_ref=str(raw["raw_ref"]),
        snippet=str(raw["snippet"]),
        gold_label=str(raw["gold_label"]),
        baseline_decision=str(raw["baseline_decision"]),
        ai_decision=str(raw["ai_decision"]),
        final_decision=str(raw["final_decision"]),
        accepted=raw["accepted"],
        schema_valid=raw["schema_valid"],
        quote_verified=raw["quote_verified"],
        latency_ms=int(raw["latency_ms"]),
        usage={str(key): int(value) for key, value in usage.items()},
        request_id=str(raw.get("request_id", "")),
        input_sha256=str(raw.get("input_sha256", "")),
        error=str(raw.get("error", "")),
    )


def _locked_prediction_from_dict(raw: Mapping[str, Any]) -> LockedPredictionRow:
    for field in ("baseline_decision", "ai_decision", "final_decision"):
        if raw.get(field) not in _DECISIONS:
            raise ValueError(f"{field} 非法")
    if "gold_label" in raw:
        raise ValueError("锁定预测不得包含 gold_label")
    for field in ("accepted", "schema_valid", "quote_verified"):
        if not isinstance(raw.get(field), bool):
            raise ValueError(f"{field} 必须是 bool")
    usage = raw.get("usage", {})
    if not isinstance(usage, dict):
        raise ValueError("usage 必须是对象")
    return LockedPredictionRow(
        evidence_id=str(raw["evidence_id"]),
        firmware_id=str(raw["firmware_id"]),
        check_code=str(raw["check_code"]),
        raw_ref=str(raw["raw_ref"]),
        snippet=str(raw["snippet"]),
        baseline_decision=str(raw["baseline_decision"]),
        ai_decision=str(raw["ai_decision"]),
        final_decision=str(raw["final_decision"]),
        accepted=raw["accepted"],
        schema_valid=raw["schema_valid"],
        quote_verified=raw["quote_verified"],
        latency_ms=int(raw["latency_ms"]),
        usage={str(key): int(value) for key, value in usage.items()},
        request_id=str(raw.get("request_id", "")),
        input_sha256=str(raw.get("input_sha256", "")),
        error=str(raw.get("error", "")),
    )


def select_evenly_spaced(items: Sequence[EvalItem], limit: int) -> list[EvalItem]:
    if limit <= 0:
        raise ValueError("limit 必须大于 0")
    if limit >= len(items):
        return list(items)
    if limit == 1:
        return [items[0]]
    indexes = [
        index * (len(items) - 1) // (limit - 1)
        for index in range(limit)
    ]
    return [items[index] for index in indexes]


def deduplicate_rows(rows: Sequence[PredictionRow]) -> list[PredictionRow]:
    seen: set[str] = set()
    kept: list[PredictionRow] = []
    for row in rows:
        normalized = " ".join(row.snippet.split())
        if normalized in seen:
            continue
        seen.add(normalized)
        kept.append(row)
    return kept


def wilson_interval(
    successes: int,
    total: int,
    *,
    z: float = 1.959963984540054,
) -> tuple[float | None, float | None]:
    if successes < 0 or total < 0 or successes > total:
        raise ValueError("Wilson 参数必须满足 0 <= successes <= total")
    if total == 0:
        return None, None
    proportion = successes / total
    denominator = 1.0 + z * z / total
    centre = (proportion + z * z / (2.0 * total)) / denominator
    margin = (
        z
        * math.sqrt(
            proportion * (1.0 - proportion) / total + z * z / (4.0 * total * total)
        )
        / denominator
    )
    return max(0.0, centre - margin), min(1.0, centre + margin)


def _rate_metric(numerator: int, denominator: int) -> dict[str, Any]:
    low, high = wilson_interval(numerator, denominator)
    return {
        "numerator": numerator,
        "denominator": denominator,
        "value": numerator / denominator if denominator else None,
        "ci95": [low, high],
        "ci95_method": "Wilson",
    }


def _f1_counts(rows: Sequence[PredictionRow], field: str) -> float | None:
    tp = fp = fn = 0
    for row in rows:
        predicted = row.final_decision if field == "final_decision" else getattr(row, field)
        if (
            row.gold_label not in {"support", "reject"}
            or predicted not in {"support", "reject"}
        ):
            continue
        gold_positive = row.gold_label == "support"
        predicted_positive = predicted == "support"
        tp += gold_positive and predicted_positive
        fp += not gold_positive and predicted_positive
        fn += gold_positive and not predicted_positive
    if tp + fp == 0 or tp + fn == 0:
        return None
    precision = tp / (tp + fp)
    recall = tp / (tp + fn)
    if precision + recall == 0:
        return 0.0
    return 2 * precision * recall / (precision + recall)


def _bootstrap_f1_ci(
    rows: Sequence[PredictionRow],
    field: str,
    *,
    iterations: int = 2_000,
) -> list[float | None]:
    if not rows:
        return [None, None]
    rng = random.Random(_BOOTSTRAP_SEED)
    values: list[float] = []
    for _ in range(iterations):
        sample = [rows[rng.randrange(len(rows))] for _ in range(len(rows))]
        value = _f1_counts(sample, field)
        if value is not None:
            values.append(value)
    if not values:
        return [None, None]
    values.sort()
    low_index = int(0.025 * (len(values) - 1))
    high_index = int(0.975 * (len(values) - 1))
    return [values[low_index], values[high_index]]


def _classification_metrics(rows: Sequence[PredictionRow], field: str) -> dict[str, Any]:
    tp = fp = fn = tn = 0
    uncertain = exact = wrong_delete = wrong_retain = 0
    for row in rows:
        predicted = row.final_decision if field == "final_decision" else getattr(row, field)
        binary = (
            row.gold_label in {"support", "reject"}
            and predicted in {"support", "reject"}
        )
        if binary:
            predicted_positive = predicted == "support"
            gold_positive = row.gold_label == "support"
            tp += gold_positive and predicted_positive
            fp += not gold_positive and predicted_positive
            fn += gold_positive and not predicted_positive
            tn += not gold_positive and not predicted_positive
        uncertain += predicted == "uncertain"
        exact += predicted == row.gold_label
        wrong_delete += row.gold_label == "support" and predicted == "reject"
        wrong_retain += row.gold_label == "reject" and predicted == "support"
    precision = _rate_metric(tp, tp + fp)
    recall = _rate_metric(tp, tp + fn)
    f1_value = _f1_counts(rows, field)
    support_total = sum(row.gold_label == "support" for row in rows)
    reject_total = sum(row.gold_label == "reject" for row in rows)
    return {
        "n": len(rows),
        "classified_n": tp + fp + fn + tn,
        "confusion": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
        "precision": precision,
        "recall": recall,
        "f1": {
            "value": f1_value,
            "ci95": _bootstrap_f1_ci(rows, field),
            "ci95_method": "paired bootstrap, 2000 resamples",
        },
        "exact_accuracy": _rate_metric(exact, len(rows)),
        "wrongly_deleted_evidence": {
            **_rate_metric(wrong_delete, support_total),
            "count": wrong_delete,
        },
        "wrongly_retained_noise": {
            **_rate_metric(wrong_retain, reject_total),
            "count": wrong_retain,
        },
        "uncertain": {
            **_rate_metric(uncertain, len(rows)),
            "count": uncertain,
        },
    }


def mcnemar_exact(baseline_only: int, final_only: int) -> dict[str, Any]:
    if baseline_only < 0 or final_only < 0:
        raise ValueError("McNemar 计数不能为负数")
    discordant = baseline_only + final_only
    if discordant == 0:
        return {"baseline_only": 0, "final_only": 0, "discordant": 0, "p_value": 1.0}
    tail = min(baseline_only, final_only)
    probability = 2.0 * sum(
        math.comb(discordant, value) for value in range(tail + 1)
    ) / (2**discordant)
    return {
        "baseline_only": baseline_only,
        "final_only": final_only,
        "discordant": discordant,
        "p_value": min(1.0, probability),
    }


def _latency_summary_ms(latencies: Iterable[int]) -> dict[str, Any]:
    values = sorted(latencies)
    if not values:
        return {"n": 0, "mean_ms": None, "median_ms": None, "p95_ms": None, "total_ms": 0}
    index = max(0, math.ceil(0.95 * len(values)) - 1)
    return {
        "n": len(values),
        "mean_ms": statistics.fmean(values),
        "median_ms": statistics.median(values),
        "p95_ms": values[index],
        "total_ms": sum(values),
    }


def _latency_summary(rows: Sequence[PredictionRow]) -> dict[str, Any]:
    return _latency_summary_ms(row.latency_ms for row in rows)


def _token_summary(rows: Sequence[PredictionRow]) -> dict[str, int]:
    names = ("prompt_tokens", "completion_tokens", "total_tokens")
    return {
        name: sum(int(row.usage.get(name, 0)) for row in rows)
        for name in names
    }


def evaluate_rows(rows: Sequence[PredictionRow]) -> dict[str, Any]:
    if not rows:
        raise ValueError("没有可统计的预测结果")
    baseline_correct = [row.gold_label == row.baseline_decision for row in rows]
    final_correct = [row.gold_label == row.final_decision for row in rows]
    baseline_only = sum(base and not final for base, final in zip(baseline_correct, final_correct))
    final_only = sum(not base and final for base, final in zip(baseline_correct, final_correct))
    deployment_correct = [
        row.gold_label == row.deployment_decision for row in rows
    ]
    deployment_base_only = sum(
        base and not deployed
        for base, deployed in zip(baseline_correct, deployment_correct)
    )
    deployment_final_only = sum(
        not base and deployed
        for base, deployed in zip(baseline_correct, deployment_correct)
    )
    by_check = {}
    for code in sorted({row.check_code for row in rows}):
        group = [row for row in rows if row.check_code == code]
        by_check[code] = {
            "n": len(group),
            "baseline": _classification_metrics(group, "baseline_decision"),
            "ai_raw": _classification_metrics(group, "ai_decision"),
            "rules_plus_ai": _classification_metrics(group, "final_decision"),
            "deployment": _classification_metrics(group, "deployment_decision"),
        }
    return {
        "n": len(rows),
        "label_counts": {
            label: sum(row.gold_label == label for row in rows) for label in sorted(_LABELS)
        },
        "ai_decision_counts": {
            label: sum(row.ai_decision == label for row in rows) for label in sorted(_DECISIONS)
        },
        "baseline": _classification_metrics(rows, "baseline_decision"),
        "ai_raw": _classification_metrics(rows, "ai_decision"),
        "rules_plus_ai": _classification_metrics(rows, "final_decision"),
        "deployment": _classification_metrics(rows, "deployment_decision"),
        "by_check": by_check,
        "schema_valid": _rate_metric(sum(row.schema_valid for row in rows), len(rows)),
        "quote_verified": _rate_metric(sum(row.quote_verified for row in rows), len(rows)),
        "accepted": _rate_metric(sum(row.accepted for row in rows), len(rows)),
        "mcnemar_exact_accuracy": mcnemar_exact(baseline_only, final_only),
        "mcnemar_deployment_accuracy": mcnemar_exact(
            deployment_base_only,
            deployment_final_only,
        ),
        "latency": _latency_summary(rows),
        "tokens": _token_summary(rows),
        "failures": [
            {
                "evidence_id": row.evidence_id,
                "check_code": row.check_code,
                "error": row.error,
                "schema_valid": row.schema_valid,
                "quote_verified": row.quote_verified,
            }
            for row in rows
            if not row.accepted
        ],
    }


def _deployment_deltas(
    overall: Mapping[str, Any],
    deduplicated: Mapping[str, Any],
) -> dict[str, Any]:
    baseline = overall["baseline"]
    deployment = overall["deployment"]
    baseline_f1 = baseline["f1"]["value"]
    deployment_f1 = deployment["f1"]["value"]
    f1_delta = (
        deployment_f1 - baseline_f1
        if deployment_f1 is not None and baseline_f1 is not None
        else None
    )
    exact_delta = (
        deployment["exact_accuracy"]["numerator"]
        - baseline["exact_accuracy"]["numerator"]
    )
    new_false_deletions = (
        baseline["confusion"]["tp"] - deployment["confusion"]["tp"]
    )
    fixed_noise = deployment["confusion"]["tn"] - baseline["confusion"]["tn"]
    dedup_baseline_f1 = deduplicated["baseline"]["f1"]["value"]
    dedup_deployment_f1 = deduplicated["deployment"]["f1"]["value"]
    dedup_exact_delta = (
        deduplicated["deployment"]["exact_accuracy"]["numerator"]
        - deduplicated["baseline"]["exact_accuracy"]["numerator"]
    )
    criterion_direction = bool(
        dedup_baseline_f1 is not None
        and dedup_deployment_f1 is not None
        and dedup_deployment_f1 >= dedup_baseline_f1
        and dedup_exact_delta >= 0
    )
    return {
        "f1_delta": f1_delta,
        "exact_delta": exact_delta,
        "new_false_deletions": new_false_deletions,
        "fixed_noise": fixed_noise,
        "dedup_exact_delta": dedup_exact_delta,
        "criterion_direction": criterion_direction,
        "dedup_f1_delta": (
            dedup_deployment_f1 - dedup_baseline_f1
            if dedup_deployment_f1 is not None and dedup_baseline_f1 is not None
            else None
        ),
    }


def _success_criteria(
    overall: Mapping[str, Any],
    deduplicated: Mapping[str, Any],
) -> dict[str, Any]:
    delta = _deployment_deltas(overall, deduplicated)
    f1_delta = delta["f1_delta"]
    exact_delta = delta["exact_delta"]
    new_false_deletions = delta["new_false_deletions"]
    fixed_noise = delta["fixed_noise"]
    return {
        "f1_gain_at_least_0_05": {
            "passed": bool(f1_delta is not None and f1_delta >= 0.05),
            "observed": f1_delta,
            "threshold": 0.05,
        },
        "exact_correct_net_gain_at_least_3": {
            "passed": exact_delta >= 3,
            "observed": exact_delta,
            "threshold": 3,
        },
        "new_false_deletions_at_most_1": {
            "passed": new_false_deletions <= 1,
            "observed": new_false_deletions,
            "threshold": 1,
        },
        "fixed_noise_minus_false_deletions_at_least_2": {
            "passed": fixed_noise - new_false_deletions >= 2,
            "observed": fixed_noise - new_false_deletions,
            "threshold": 2,
            "fixed_noise": fixed_noise,
            "new_false_deletions": new_false_deletions,
        },
        "deduplicated_direction_consistent": {
            "passed": delta["criterion_direction"],
            "full_exact_delta": exact_delta,
            "deduplicated_exact_delta": delta["dedup_exact_delta"],
            "deduplicated_f1_delta": delta["dedup_f1_delta"],
        },
    }


def _success_assessment(
    overall: Mapping[str, Any],
    deduplicated: Mapping[str, Any],
) -> dict[str, Any]:
    criteria = _success_criteria(overall, deduplicated)
    return {
        "passed": all(item["passed"] for item in criteria.values()),
        "criteria": criteria,
    }


def _cache_key(item: EvalItem, model: str, prompt_version: str) -> str:
    payload = "\0".join(
        (
            model,
            prompt_version,
            item.evidence_id,
            hashlib.sha256(item.snippet.encode("utf-8")).hexdigest(),
        )
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _load_cache(path: Path) -> dict[str, AIReviewResult]:
    if not path.is_file():
        return {}
    cache: dict[str, AIReviewResult] = {}
    for raw in _read_jsonl(path):
        result_raw = raw.get("result")
        if not isinstance(result_raw, dict):
            continue
        try:
            result = AIReviewResult(**result_raw)
        except TypeError:
            continue
        cache[str(raw.get("cache_key", ""))] = result
    return cache


def _append_cache(path: Path, key: str, result: AIReviewResult) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8", newline="\n") as handle:
        handle.write(
            json.dumps(
                {
                    "cache_key": key,
                    "recorded_at": datetime.now(timezone.utc).isoformat(),
                    "result": result.to_dict(),
                },
                ensure_ascii=False,
            )
            + "\n"
        )


def _audit_cache(path: Path) -> dict[str, Any]:
    records = _read_jsonl(path) if path.is_file() else []
    results: list[AIReviewResult] = []
    recorded_attempts: list[int] = []
    attempts_complete = True
    keys: list[str] = []
    for raw in records:
        result_raw = raw.get("result")
        if not isinstance(result_raw, dict):
            continue
        try:
            result = AIReviewResult(**result_raw)
        except TypeError:
            continue
        results.append(result)
        if "attempts" in result_raw:
            recorded_attempts.append(result.attempts)
        else:
            attempts_complete = False
            recorded_attempts.append(1 + (not result.accepted))
        keys.append(str(raw.get("cache_key", "")))
    tokens = {
        name: sum(int(result.usage.get(name, 0)) for result in results)
        for name in ("prompt_tokens", "completion_tokens", "total_tokens")
    }
    failures = sum(not result.accepted for result in results)
    http_attempts = sum(recorded_attempts)
    return {
        "calls": len(results),
        "unique_requests": len(set(keys)),
        "http_attempts": http_attempts,
        "retried_calls": http_attempts - len(results),
        "retry_count_status": (
            "完整记录"
            if attempts_complete
            else "下界；成功路径重试未单独留痕"
        ),
        "strict_failures": failures,
        "strict_failure_rate": _rate_metric(failures, len(results)),
        "observed_tokens": tokens,
        "latency": _latency_summary_ms(result.latency_ms for result in results),
    }


def _write_call_log(cache_path: Path, calls_path: Path) -> None:
    """把每次真实调用写成脱敏记录；保留失败尝试，不只保留最终结果。"""
    lines: list[str] = []
    for raw in _read_jsonl(cache_path):
        result = raw.get("result")
        if not isinstance(result, dict):
            continue
        payload = {
            key: value
            for key, value in result.items()
            if key not in {"grounded_quote", "reason"}
        }
        quote = str(result.get("grounded_quote", ""))
        reason = str(result.get("reason", ""))
        payload["cache_key"] = str(raw.get("cache_key", ""))
        payload["recorded_at"] = str(raw.get("recorded_at", ""))
        payload["grounded_quote_sha256"] = hashlib.sha256(
            quote.encode("utf-8")
        ).hexdigest()
        payload["reason_sha256"] = hashlib.sha256(reason.encode("utf-8")).hexdigest()
        lines.append(json.dumps(payload, ensure_ascii=False))
    target = Path(calls_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(
        "\n".join(lines) + ("\n" if lines else ""),
        encoding="utf-8",
    )


def _write_predictions(path: Path, rows: Sequence[PredictionRow]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as handle:
        for row in rows:
            handle.write(json.dumps(row.to_dict(), ensure_ascii=False) + "\n")


def _write_locked_predictions(
    path: Path,
    rows: Sequence[LockedPredictionRow],
) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as handle:
        for row in rows:
            handle.write(json.dumps(row.to_dict(), ensure_ascii=False) + "\n")


def _write_reviews(path: Path, reviews: Sequence[AIReviewResult]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(
            [review.to_dict() for review in reviews],
            ensure_ascii=False,
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )


def _sha256_path(path: str | Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def write_prediction_lock(
    lock_path: str | Path,
    *,
    eval_set_path: str | Path,
    manifest_path: str | Path,
    predictions_path: str | Path,
    reviews_path: str | Path,
    trace_path: str | Path,
    cache_path: str | Path,
    rows: Sequence[LockedPredictionRow],
    model: str,
    prompt_version: str,
) -> dict[str, Any]:
    """在读取任何 gold 标签前冻结预测及其哈希。"""
    if any("gold_label" in row.to_dict() for row in rows):
        raise ValueError("锁定预测不得包含 gold_label")
    payload = {
        "locked_at": datetime.now(timezone.utc).isoformat(),
        "labels_accessed_by_locker": False,
        "n": len(rows),
        "model": model,
        "prompt_version": prompt_version,
        "eval_set": {
            "path": str(eval_set_path),
            "sha256": _sha256_path(eval_set_path),
        },
        "eval_manifest": {
            "path": str(manifest_path),
            "sha256": _sha256_path(manifest_path),
        },
        "predictions": {
            "path": str(predictions_path),
            "sha256": _sha256_path(predictions_path),
        },
        "reviews": {
            "path": str(reviews_path),
            "sha256": _sha256_path(reviews_path),
        },
        "review_trace": {
            "path": str(trace_path),
            "sha256": _sha256_path(trace_path),
        },
        "cache": {
            "path": str(cache_path),
            "sha256": _sha256_path(cache_path),
        },
    }
    target = Path(lock_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    return payload


def load_prediction_lock(
    lock_path: str | Path,
    *,
    predictions_path: str | Path,
    reviews_path: str | Path,
    trace_path: str | Path,
) -> dict[str, Any]:
    """先验证锁定哈希，调用方随后才允许读取标签。"""
    data = json.loads(Path(lock_path).read_text(encoding="utf-8"))
    if data.get("labels_accessed_by_locker") is not False:
        raise ValueError("预测锁未声明标签隔离状态")
    checks = (
        ("predictions", predictions_path),
        ("reviews", reviews_path),
        ("review_trace", trace_path),
    )
    for name, expected_path in checks:
        entry = data.get(name)
        if not isinstance(entry, dict):
            raise ValueError(f"预测锁缺少 {name}")
        locked_path = Path(str(entry.get("path", "")))
        actual_path = Path(expected_path)
        if locked_path.resolve() != actual_path.resolve():
            raise ValueError(f"预测锁 {name} 路径不一致")
        if _sha256_path(actual_path) != str(entry.get("sha256", "")):
            raise ValueError(f"预测锁 {name} 哈希不一致")
    return data


def load_locked_predictions(path: str | Path) -> list[LockedPredictionRow]:
    rows = [_locked_prediction_from_dict(raw) for raw in _read_jsonl(Path(path))]
    ids = [row.evidence_id for row in rows]
    if len(ids) != len(set(ids)):
        raise ValueError("锁定预测 evidence_id 重复")
    return rows


def _cost_summary(
    tokens: Mapping[str, int],
    prompt_price: float | None,
    completion_price: float | None,
    currency: str,
) -> dict[str, Any]:
    if prompt_price is None or completion_price is None:
        return {
            "currency": currency,
            "prompt_price_per_1k": prompt_price,
            "completion_price_per_1k": completion_price,
            "amount": None,
            "status": "TODO(verify): 未提供可核验单价，不折算金额",
        }
    amount = (
        tokens.get("prompt_tokens", 0) * prompt_price
        + tokens.get("completion_tokens", 0) * completion_price
    ) / 1000.0
    return {
        "currency": currency,
        "prompt_price_per_1k": prompt_price,
        "completion_price_per_1k": completion_price,
        "amount": amount,
        "status": "calculated_from_configured_unit_prices",
    }


def _safe_rate(metric: Mapping[str, Any]) -> str:
    value = metric.get("value")
    if value is None:
        return "N/A"
    low, high = metric.get("ci95", [None, None])
    if low is None or high is None:
        return f"{value:.4f} (n={metric.get('denominator', '?')})"
    return (
        f"{value:.4f} (n={metric.get('denominator', '?')}, "
        f"95% CI {low:.4f}-{high:.4f})"
    )


def _format_ms(value: Any) -> str:
    return f"{value:.1f}" if isinstance(value, (int, float)) else "N/A"


def _render_family(title: str, metrics: Mapping[str, Any]) -> list[str]:
    return [
        f"### {title}",
        "",
        f"- 全部样本 n={metrics['n']}；二分类有效样本 "
        f"n={metrics['classified_n']}（排除 uncertain）。",
        "",
        "| 指标 | 估计与 95% CI |",
        "|---|---:|",
        f"| Precision | {_safe_rate(metrics['precision'])} |",
        f"| Recall | {_safe_rate(metrics['recall'])} |",
        f"| F1 | {metrics['f1']['value'] if metrics['f1']['value'] is not None else 'N/A'} "
        f"(95% CI {metrics['f1']['ci95'][0]}-{metrics['f1']['ci95'][1]}) |",
        f"| 误删真实证据 | {metrics['wrongly_deleted_evidence']['count']} / "
        f"{metrics['wrongly_deleted_evidence']['denominator']}，"
        f"{_safe_rate(metrics['wrongly_deleted_evidence'])} |",
        f"| 错误保留噪声 | {metrics['wrongly_retained_noise']['count']} / "
        f"{metrics['wrongly_retained_noise']['denominator']}，"
        f"{_safe_rate(metrics['wrongly_retained_noise'])} |",
        f"| uncertain | {metrics['uncertain']['count']} / {metrics['n']}，"
        f"{_safe_rate(metrics['uncertain'])} |",
        f"| 三分类完全正确率 | {_safe_rate(metrics['exact_accuracy'])} |",
        "",
    ]


def _report_conclusion(result: Mapping[str, Any]) -> str:
    assessment = result.get("success_assessment", {})
    if assessment.get("passed") is True:
        return (
            "v2 通过预设门槛；仅在受控辅助范围内报告，仍须人工逐条批准删除 E3。"
        )
    return (
        "v2 未通过预设门槛；停止在同一集合上调参后重报，"
        "维持 AI 不自动删除 E3 的保守边界。"
    )


def _render_report_header(result: Mapping[str, Any]) -> list[str]:
    overall = result["overall"]
    return [
        "# MaaS E3 评测结果",
        "",
        f"- 生成时间：{result['generated_at']}",
        f"- 模式：`{result['mode']}`",
        f"- 模型：`{result['model']}`；prompt：`{result['prompt_version']}`",
        f"- 样本：全量 n={overall['n']}；去重敏感性 n={result['deduplicated']['n']}",
        f"- 标签分布：{overall['label_counts']}",
        f"- 结论：{_report_conclusion(result)}",
        f"- 预测锁：`{result.get('prediction_lock', {}).get('path', 'N/A')}`；"
        f"SHA-256 `{result.get('prediction_lock', {}).get('sha256', 'N/A')}`",
        "- 统计口径：`support` 为正类；二分类指标排除任何 gold 或预测为 "
        "`uncertain` 的样本，三分类准确率仍按全部样本计算。",
        "- 置信区间：比例指标使用 Wilson 95% CI；F1 使用固定随机种子的 "
        "paired bootstrap 敏感性区间。",
        "- 部署口径：沿用规则的 `support` candidate，只有严格通过的 AI `reject` "
        "才删除证据；`support` 和 `uncertain` 均保留。",
        "",
        "## 全量结果",
        "",
    ]


def _render_success_gates(result: Mapping[str, Any]) -> list[str]:
    assessment = result.get("success_assessment")
    if not isinstance(assessment, dict):
        return []
    labels = {
        "f1_gain_at_least_0_05": "实际部署 F1 增益 >= 0.05",
        "exact_correct_net_gain_at_least_3": "完全正确数净增 >= 3",
        "new_false_deletions_at_most_1": "新增误删 support <= 1",
        "fixed_noise_minus_false_deletions_at_least_2": "修复噪声比新增误删多 >= 2",
        "deduplicated_direction_consistent": "去重口径方向一致",
    }
    lines = ["## 成功门槛", "", f"- 总结论：{'通过' if assessment['passed'] else '未通过'}", ""]
    lines.extend(["| 门槛 | 观测 | 结果 |", "|---|---:|---|"])
    for name, item in assessment["criteria"].items():
        observed = item.get("observed")
        if observed is None:
            observed = {
                "full_exact_delta": item.get("full_exact_delta"),
                "deduplicated_exact_delta": item.get("deduplicated_exact_delta"),
                "deduplicated_f1_delta": item.get("deduplicated_f1_delta"),
            }
        lines.append(
            f"| {labels.get(name, name)} | `{observed}` | "
            f"{'通过' if item['passed'] else '未通过'} |"
        )
    lines.append("")
    return lines


def _render_checks(result: Mapping[str, Any]) -> list[str]:
    overall = result["overall"]
    exact_mcnemar = overall["mcnemar_exact_accuracy"]
    deploy_mcnemar = overall["mcnemar_deployment_accuracy"]
    unverified = (
        overall["quote_verified"]["denominator"]
        - overall["quote_verified"]["numerator"]
    )
    return [
        "## 显著性与安全检查",
        "",
        f"- McNemar（三分类记录，b={exact_mcnemar['baseline_only']}，"
        f"c={exact_mcnemar['final_only']}）：p={exact_mcnemar['p_value']:.6f}",
        f"- McNemar（实际部署，b={deploy_mcnemar['baseline_only']}，"
        f"c={deploy_mcnemar['final_only']}）：p={deploy_mcnemar['p_value']:.6f}",
        f"- Schema 合法率：{_safe_rate(overall['schema_valid'])}",
        f"- 引用逐字可验证率：{_safe_rate(overall['quote_verified'])}",
        f"- 未逐字定位引用：{unverified} 条；相关结果不得用于删除 E3。",
        f"- 实际调用：{result['invocations']['calls']} 次，"
        f"唯一请求 {result['invocations']['unique_requests']}，"
        f"HTTP 尝试 {result['invocations'].get('http_attempts', 'N/A')} 次，"
        f"重试 {result['invocations']['retried_calls']} 次。",
        f"- 最终严格失败：{result['invocations']['strict_failures']} 次，"
        f"{_safe_rate(result['invocations']['strict_failure_rate'])}；"
        "失败项已按配置重试。",
        f"- 重试计数状态：{result['invocations'].get('retry_count_status', 'N/A')}。",
        f"- AI 错误升级 E1/E2 数量：{result['safety']['ai_level_upgrades']}",
        "- AI 对 control 的 `support` 不进入最终证据集；最终决策仍为规则 `reject`。",
        "- AI 默认只生成删除建议，必须经独立人工批准后才可能删除 E3。",
        "",
    ]


def _render_by_check(result: Mapping[str, Any]) -> list[str]:
    rows = []
    for code, metrics in result["overall"]["by_check"].items():
        baseline = metrics["baseline"]
        deployment = metrics["deployment"]
        delta = (
            deployment["exact_accuracy"]["numerator"]
            - baseline["exact_accuracy"]["numerator"]
        )
        new_false_deletions = baseline["confusion"]["tp"] - deployment["confusion"]["tp"]
        fixed_noise = deployment["confusion"]["tn"] - baseline["confusion"]["tn"]
        rows.append(
            f"| `{code}` | {metrics['n']} | "
            f"{baseline['exact_accuracy']['value']:.4f} | "
            f"{deployment['exact_accuracy']['value']:.4f} | "
            f"{delta:+d} | "
            f"{new_false_deletions} | "
            f"{fixed_noise} |"
        )
    return [
        "## 分检查项结果",
        "",
        "| 检查项 | n | 基线完全正确率 | 部署完全正确率 | 净变化 | "
        "新增误删支持 | 修复噪声 |",
        "|---|---:|---:|---:|---:|---:|---:|",
        *rows,
        "",
    ]


def _render_dedup_and_performance(result: Mapping[str, Any]) -> list[str]:
    overall = result["overall"]
    deduplicated = result["deduplicated"]
    invocations = result["invocations"]
    amount = result["cost"]["amount"]
    return [
        "## 去重敏感性",
        "",
        f"- 按规范化 snippet 保留首次出现：n={deduplicated['n']}。",
        f"- 去重后规则基线 F1：{deduplicated['baseline']['f1']['value']}；"
        f"规则+AI 实际部署 F1：{deduplicated['deployment']['f1']['value']}。",
        f"- 去重后 McNemar（三分类记录）p："
        f"{deduplicated['mcnemar_exact_accuracy']['p_value']:.6f}；"
        f"（实际部署）p："
        f"{deduplicated['mcnemar_deployment_accuracy']['p_value']:.6f}。",
        "",
        "## 性能与成本",
        "",
        f"- 延迟：n={overall['latency']['n']}，"
        f"均值 {_format_ms(overall['latency']['mean_ms'])} ms，"
        f"中位数 {_format_ms(overall['latency']['median_ms'])} ms，"
        f"P95 {overall['latency']['p95_ms']} ms。",
        f"- 实际调用延迟（含 {invocations['strict_failures']} 次失败尝试）："
        f"均值 {_format_ms(invocations['latency']['mean_ms'])} ms，"
        f"中位数 {_format_ms(invocations['latency']['median_ms'])} ms，"
        f"P95 {invocations['latency']['p95_ms']} ms。",
        f"- Token：{invocations['observed_tokens']}（包含重试的可观测用量）。",
        f"- 金额：{amount if amount is not None else 'N/A'} "
        f"{result['cost']['currency']}；{result['cost']['status']}。",
        "",
    ]


def _render_limitations(result: Mapping[str, Any]) -> list[str]:
    overall = result["overall"]
    schema_invalid = (
        overall["schema_valid"]["denominator"]
        - overall["schema_valid"]["numerator"]
    )
    quote_unverified = (
        overall["quote_verified"]["denominator"]
        - overall["quote_verified"]["numerator"]
    )
    lines = [
        "## 失败与限制",
        "",
        f"- 最终严格接受失败：{len(overall['failures'])} 条。",
        f"- 最终 Schema 非法：{schema_invalid} 条。",
        f"- 最终引用未逐字验证：{quote_unverified} 条。",
        "- 最终标签来自双盲标注与人工裁决记录；仍需负责人复核。",
        f"- 本集 n={overall['n']}，只对实际覆盖的检查项作受控诊断结论。",
        "- 去重结果仅用于敏感性分析，不能外推为独立泛化样本。",
        "- 静态片段只支持 E3 候选判断，不表示已成功利用或实测漏洞。",
        "",
    ]
    if overall["failures"]:
        lines.extend(["### 失败明细", ""])
        for failure in overall["failures"]:
            lines.append(
                f"- `{failure['evidence_id']}` {failure['check_code']}："
                f"{failure['error'] or '未知错误'}"
            )
        lines.append("")
    return lines


def _render_markdown(result: Mapping[str, Any]) -> str:
    overall = result["overall"]
    lines = _render_report_header(result)
    lines.extend(_render_family("AI 原始判断（仅分析）", overall["ai_raw"]))
    lines.extend(_render_family("规则基线", overall["baseline"]))
    lines.extend(_render_family("规则+AI（三分类记录）", overall["rules_plus_ai"]))
    lines.extend(_render_family("规则+AI（实际部署：uncertain 保留）", overall["deployment"]))
    lines.extend(_render_success_gates(result))
    lines.extend(_render_checks(result))
    lines.extend(_render_by_check(result))
    lines.extend(_render_dedup_and_performance(result))
    lines.extend(_render_limitations(result))
    return "\n".join(lines)


def _load_aligned_items(
    eval_set_path: str | Path,
    labels_path: str | Path,
    limit: int | None,
) -> tuple[list[EvalItem], dict[str, str]]:
    items = load_eval_items(eval_set_path)
    labels = load_labels(labels_path)
    item_ids = {item.evidence_id for item in items}
    if set(labels) != item_ids:
        missing = sorted(item_ids - set(labels))
        extra = sorted(set(labels) - item_ids)
        raise ValueError(f"标签与评测集不一致: missing={missing[:5]}, extra={extra[:5]}")
    if limit is not None:
        items = select_evenly_spaced(items, limit)
    return items, labels


def _execute_reviews(
    items: Sequence[EvalItem],
    baseline_keys: set[tuple[str, str, str]],
    config: Any,
    cache_target: Path,
    retry_failed: bool,
    max_total_tokens: int,
) -> tuple[list[AIReviewResult], list[LockedPredictionRow], int]:
    reviewer = MaaSReviewer(config)
    cache = _load_cache(cache_target)
    results: list[AIReviewResult] = []
    rows: list[LockedPredictionRow] = []
    total_tokens = 0
    new_calls = 0
    for index, item in enumerate(items, 1):
        key = _cache_key(item, config.model, config.prompt_version)
        cached = cache.get(key)
        use_cache = cached is not None and not (retry_failed and not cached.accepted)
        result = cached if use_cache else reviewer.review(item.review_input())
        if not use_cache:
            _append_cache(cache_target, key, result)
            cache[key] = result
            new_calls += 1
            total_tokens += int(result.usage.get("total_tokens", 0))
            if total_tokens > max_total_tokens:
                raise RuntimeError(
                    f"token 预算超限: {total_tokens} > {max_total_tokens}"
                )
        results.append(result)
        baseline_support = (
            item.firmware_id,
            item.check_code,
            item.raw_ref,
        ) in baseline_keys
        rows.append(
            build_locked_prediction_row(
                item,
                result,
                baseline_support,
            )
        )
        source = "cache" if use_cache else "call"
        print(
            f"[{index}/{len(items)}] {item.evidence_id} "
            f"{result.decision} {source} {result.latency_ms}ms",
            flush=True,
        )
    return results, rows, new_calls


def _build_eval_result(
    *,
    items: Sequence[EvalItem],
    labels: Mapping[str, str],
    rows: Sequence[PredictionRow],
    model: str,
    prompt_version: str,
    cache_target: Path,
    new_calls: int,
    dataset_paths: tuple[str | Path, str | Path, str | Path],
    prediction_lock: Mapping[str, Any] | None,
    limit: int | None,
    prompt_price: float | None,
    completion_price: float | None,
    currency: str,
) -> dict[str, Any]:
    eval_set_path, labels_path, manifest_path = dataset_paths
    overall = evaluate_rows(rows)
    dedup_rows = deduplicate_rows(rows)
    deduplicated = evaluate_rows(dedup_rows)
    deduplicated["dropped_duplicate_rows"] = len(rows) - len(dedup_rows)
    cache_audit = _audit_cache(cache_target)
    generated_at = datetime.now(timezone.utc).isoformat()
    result: dict[str, Any] = {
        "generated_at": generated_at,
        "mode": "smoke" if limit is not None and limit < len(labels) else "full",
        "model": model,
        "prompt_version": prompt_version,
        "dataset": {
            "eval_set": str(eval_set_path),
            "labels": str(labels_path),
            "manifest": str(manifest_path),
            "selected_n": len(items),
        },
        "cache": {
            "path": str(cache_target),
            "new_calls": new_calls,
            "cache_hits": len(items) - new_calls,
        },
        "invocations": cache_audit,
        "overall": overall,
        "deduplicated": deduplicated,
        "success_assessment": _success_assessment(overall, deduplicated),
        "safety": {"ai_level_upgrades": 0},
        "cost": _cost_summary(
            cache_audit["observed_tokens"],
            prompt_price,
            completion_price,
            currency,
        ),
    }
    _add_prediction_lock_metadata(result, prediction_lock)
    return result


def _add_prediction_lock_metadata(
    result: dict[str, Any],
    prediction_lock: Mapping[str, Any] | None,
) -> None:
    if prediction_lock is None:
        return
    lock_target = Path(str(prediction_lock.get("_path", "")))
    result["prediction_lock"] = {
        "path": str(lock_target),
        "sha256": _sha256_path(lock_target) if lock_target.is_file() else None,
        "locked_at": prediction_lock.get("locked_at"),
    }
    result["dataset"]["eval_set_sha256"] = prediction_lock.get(
        "eval_set", {}
    ).get("sha256")


def _write_eval_outputs(
    *,
    result: Mapping[str, Any],
    rows: Sequence[PredictionRow],
    reviews: Sequence[AIReviewResult],
    cache_target: Path,
    output_path: str | Path,
    result_path: str | Path,
    report_path: str | Path,
    trace_path: str | Path,
    calls_path: str | Path,
) -> None:
    _write_predictions(Path(output_path), rows)
    write_trace(trace_path, reviews)
    _write_call_log(cache_target, Path(calls_path))
    _write_eval_summary(result, result_path, report_path)


def _write_eval_summary(
    result: Mapping[str, Any],
    result_path: str | Path,
    report_path: str | Path,
) -> None:
    result_target = Path(result_path)
    result_target.parent.mkdir(parents=True, exist_ok=True)
    result_target.write_text(
        json.dumps(result, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    report_target = Path(report_path)
    report_target.parent.mkdir(parents=True, exist_ok=True)
    report_target.write_text(
        _render_markdown(result).rstrip() + "\n",
        encoding="utf-8",
    )


def run_eval(
    *,
    eval_set_path: str | Path,
    labels_path: str | Path,
    manifest_path: str | Path,
    output_path: str | Path,
    result_path: str | Path,
    report_path: str | Path,
    trace_path: str | Path,
    cache_path: str | Path,
    calls_path: str | Path,
    config_path: str | Path,
    env_file: str | Path | None,
    limit: int | None,
    retry_failed: bool,
    max_total_tokens: int,
    prompt_price: float | None,
    completion_price: float | None,
    currency: str,
) -> dict[str, Any]:
    items, labels = _load_aligned_items(eval_set_path, labels_path, limit)
    baseline_keys = load_baseline_keys(manifest_path)
    config = load_maas_config(config_path, env_file=env_file)
    cache_target = Path(cache_path)
    reviews, locked_rows, new_calls = _execute_reviews(
        items,
        baseline_keys,
        config,
        cache_target,
        retry_failed,
        max_total_tokens,
    )
    rows = [
        prediction_from_locked(row, labels[row.evidence_id])
        for row in locked_rows
    ]
    result = _build_eval_result(
        items=items,
        labels=labels,
        rows=rows,
        model=config.model,
        prompt_version=config.prompt_version,
        cache_target=cache_target,
        new_calls=new_calls,
        dataset_paths=(eval_set_path, labels_path, manifest_path),
        prediction_lock=None,
        limit=limit,
        prompt_price=prompt_price,
        completion_price=completion_price,
        currency=currency,
    )
    _write_eval_outputs(
        result=result,
        rows=rows,
        reviews=reviews,
        cache_target=cache_target,
        output_path=output_path,
        result_path=result_path,
        report_path=report_path,
        trace_path=trace_path,
        calls_path=calls_path,
    )
    return result


def run_predictions(
    *,
    eval_set_path: str | Path,
    manifest_path: str | Path,
    output_path: str | Path,
    reviews_path: str | Path,
    trace_path: str | Path,
    cache_path: str | Path,
    calls_path: str | Path,
    lock_path: str | Path,
    config_path: str | Path,
    env_file: str | Path | None,
    retry_failed: bool,
    max_total_tokens: int,
) -> dict[str, Any]:
    """运行正式预测并冻结哈希；此函数没有 labels 参数。"""
    _require_new_prediction_targets(
        output_path,
        reviews_path,
        trace_path,
        cache_path,
        calls_path,
        lock_path,
    )
    items = load_eval_items(eval_set_path)
    baseline_keys = load_baseline_keys(manifest_path)
    config = load_maas_config(config_path, env_file=env_file)
    cache_target = Path(cache_path)
    reviews, rows, new_calls = _execute_reviews(
        items, baseline_keys, config, cache_target, retry_failed, max_total_tokens
    )
    output = Path(output_path)
    reviews_target = Path(reviews_path)
    trace_target = Path(trace_path)
    _write_locked_predictions(output, rows)
    _write_reviews(reviews_target, reviews)
    write_trace(trace_target, reviews)
    _write_call_log(cache_target, Path(calls_path))
    lock = write_prediction_lock(
        lock_path,
        eval_set_path=eval_set_path,
        manifest_path=manifest_path,
        predictions_path=output,
        reviews_path=reviews_target,
        trace_path=trace_target,
        cache_path=cache_target,
        rows=rows,
        model=config.model,
        prompt_version=config.prompt_version,
    )
    return {
        "n": len(rows),
        "new_calls": new_calls,
        "lock": lock,
        "lock_sha256": _sha256_path(lock_path),
    }


def _require_new_prediction_targets(*paths: str | Path) -> None:
    existing = [str(Path(path)) for path in paths if Path(path).exists()]
    if existing:
        raise FileExistsError(f"锁定预测产物已存在，禁止覆盖: {existing}")


def _verify_lock_for_eval(
    *,
    eval_set_path: str | Path,
    manifest_path: str | Path,
    predictions_path: str | Path,
    reviews_path: str | Path,
    trace_path: str | Path,
    lock_path: str | Path,
) -> tuple[dict[str, Any], Path]:
    lock = load_prediction_lock(
        lock_path,
        predictions_path=predictions_path,
        reviews_path=reviews_path,
        trace_path=trace_path,
    )
    for name, expected_path in (
        ("eval_set", eval_set_path),
        ("eval_manifest", manifest_path),
    ):
        entry = lock.get(name, {})
        if Path(str(entry.get("path", ""))).resolve() != Path(expected_path).resolve():
            raise ValueError(f"预测锁 {name} 路径不一致")
        if _sha256_path(expected_path) != str(entry.get("sha256", "")):
            raise ValueError(f"预测锁 {name} 哈希不一致")
    cache_entry = lock.get("cache", {})
    cache_target = Path(str(cache_entry.get("path", "")))
    if not cache_target.is_file():
        raise ValueError("预测锁缓存文件不存在")
    if _sha256_path(cache_target) != str(cache_entry.get("sha256", "")):
        raise ValueError("预测锁缓存哈希不一致")
    return lock, cache_target


def _align_locked_rows(
    eval_set_path: str | Path,
    labels_path: str | Path,
    predictions_path: str | Path,
) -> tuple[list[EvalItem], dict[str, str], list[PredictionRow]]:
    items = load_eval_items(eval_set_path)
    labels = load_labels(labels_path)
    item_ids = [item.evidence_id for item in items]
    if set(labels) != set(item_ids):
        raise ValueError("标签与评测集不一致")
    locked_rows = load_locked_predictions(predictions_path)
    if [row.evidence_id for row in locked_rows] != item_ids:
        raise ValueError("锁定预测与评测集顺序或 ID 不一致")
    for item, locked in zip(items, locked_rows):
        if (
            item.firmware_id,
            item.check_code,
            item.raw_ref,
            item.snippet,
        ) != (
            locked.firmware_id,
            locked.check_code,
            locked.raw_ref,
            locked.snippet,
        ):
            raise ValueError(f"锁定预测内容不一致: {item.evidence_id}")
    rows = [
        prediction_from_locked(row, labels[row.evidence_id])
        for row in locked_rows
    ]
    return items, labels, rows


def run_locked_eval(
    *,
    eval_set_path: str | Path,
    labels_path: str | Path,
    manifest_path: str | Path,
    predictions_path: str | Path,
    reviews_path: str | Path,
    trace_path: str | Path,
    lock_path: str | Path,
    result_path: str | Path,
    report_path: str | Path,
    prompt_price: float | None,
    completion_price: float | None,
    currency: str,
) -> dict[str, Any]:
    """先验锁、后开标签；只使用已冻结预测计算指标。"""
    lock, cache_target = _verify_lock_for_eval(
        eval_set_path=eval_set_path,
        manifest_path=manifest_path,
        predictions_path=predictions_path,
        reviews_path=reviews_path,
        trace_path=trace_path,
        lock_path=lock_path,
    )
    items, labels, rows = _align_locked_rows(
        eval_set_path,
        labels_path,
        predictions_path,
    )
    lock_with_path = {**lock, "_path": str(lock_path)}
    result = _build_eval_result(
        items=items,
        labels=labels,
        rows=rows,
        model=str(lock.get("model", "")),
        prompt_version=str(lock.get("prompt_version", "")),
        cache_target=cache_target,
        new_calls=0,
        dataset_paths=(eval_set_path, labels_path, manifest_path),
        prediction_lock=lock_with_path,
        limit=None,
        prompt_price=prompt_price,
        completion_price=completion_price,
        currency=currency,
    )
    _write_eval_summary(result, result_path, report_path)
    return result


def _parse_args(argv: Sequence[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="MaaS E3 评测与统计")
    parser.add_argument("--eval-set", default="materials/ai/eval_set.jsonl")
    parser.add_argument("--labels", default="materials/ai/eval_labels.csv")
    parser.add_argument("--manifest", default="materials/ai/eval_skipped.json")
    parser.add_argument("--output", default="materials/ai/predictions.jsonl")
    parser.add_argument("--result", default="materials/ai/eval_result.json")
    parser.add_argument("--report", default="materials/ai/eval_result.md")
    parser.add_argument("--reviews", default="materials/ai/reviews.json")
    parser.add_argument("--trace", default="materials/ai/review_trace.jsonl")
    parser.add_argument("--calls", default="materials/ai/maas_calls.jsonl")
    parser.add_argument("--cache", default="materials/ai/maas_cache.jsonl")
    parser.add_argument("--lock", default=None)
    parser.add_argument("--predict-only", action="store_true")
    parser.add_argument("--evaluate-locked", action="store_true")
    parser.add_argument("--config", default="configs/ai_review.yaml")
    parser.add_argument("--env-file", default=None)
    parser.add_argument("--limit", type=int, default=None)
    parser.add_argument("--retry-failed", action="store_true")
    parser.add_argument("--max-total-tokens", type=int, default=200_000)
    parser.add_argument("--prompt-price-per-1k", type=float, default=None)
    parser.add_argument("--completion-price-per-1k", type=float, default=None)
    parser.add_argument("--currency", default="CNY")
    return parser.parse_args(argv)


def _run_prediction_command(args: argparse.Namespace) -> int:
    if not args.lock:
        raise ValueError("--predict-only 必须提供 --lock")
    summary = run_predictions(
        eval_set_path=args.eval_set,
        manifest_path=args.manifest,
        output_path=args.output,
        reviews_path=args.reviews,
        trace_path=args.trace,
        cache_path=args.cache,
        calls_path=args.calls,
        lock_path=args.lock,
        config_path=args.config,
        env_file=args.env_file,
        retry_failed=args.retry_failed,
        max_total_tokens=args.max_total_tokens,
    )
    print(
        f"n={summary['n']} new_calls={summary['new_calls']} "
        f"lock_sha256={summary['lock_sha256']}"
    )
    return 0


def _run_evaluation_command(args: argparse.Namespace) -> dict[str, Any]:
    common = {
        "eval_set_path": args.eval_set,
        "labels_path": args.labels,
        "manifest_path": args.manifest,
    }
    if args.evaluate_locked:
        if not args.lock:
            raise ValueError("--evaluate-locked 必须提供 --lock")
        return run_locked_eval(
            **common,
            predictions_path=args.output,
            reviews_path=args.reviews,
            trace_path=args.trace,
            lock_path=args.lock,
            result_path=args.result,
            report_path=args.report,
            prompt_price=args.prompt_price_per_1k,
            completion_price=args.completion_price_per_1k,
            currency=args.currency,
        )
    return run_eval(
        **common,
        output_path=args.output,
        result_path=args.result,
        report_path=args.report,
        trace_path=args.trace,
        cache_path=args.cache,
        calls_path=args.calls,
        config_path=args.config,
        env_file=args.env_file,
        limit=args.limit,
        retry_failed=args.retry_failed,
        max_total_tokens=args.max_total_tokens,
        prompt_price=args.prompt_price_per_1k,
        completion_price=args.completion_price_per_1k,
        currency=args.currency,
    )


def main(argv: Sequence[str] | None = None) -> int:
    args = _parse_args(argv)
    try:
        if args.predict_only and args.evaluate_locked:
            raise ValueError("--predict-only 与 --evaluate-locked 不能同时使用")
        if args.predict_only:
            return _run_prediction_command(args)
        result = _run_evaluation_command(args)
    except (KeyError, OSError, RuntimeError, ValueError) as exc:
        print(f"MaaS 评测失败: {exc}", file=sys.stderr)
        return 2
    overall = result["overall"]
    print(
        f"n={overall['n']} failures={len(overall['failures'])} "
        f"baseline_f1={overall['baseline']['f1']['value']} "
        f"rules_ai_f1={overall['deployment']['f1']['value']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
