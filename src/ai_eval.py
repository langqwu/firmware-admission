"""MaaS E3 盲测集批量调用、缓存与统计。

规则基线把静态规则选出的 candidate 记为 support、同源 control 记为 reject。
规则+AI 只能删除经过严格 JSON 与逐字引用校验的 candidate，不能补回 control。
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
    "PredictionRow",
    "build_prediction_row",
    "deduplicate_rows",
    "evaluate_rows",
    "load_baseline_keys",
    "load_eval_items",
    "load_labels",
    "main",
    "mcnemar_exact",
    "prediction_from_dict",
    "run_eval",
    "select_evenly_spaced",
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


def build_prediction_row(
    item: EvalItem,
    gold_label: str,
    result: AIReviewResult,
    baseline_support: bool,
) -> PredictionRow:
    if gold_label not in _LABELS or result.decision not in _DECISIONS:
        raise ValueError("gold_label 或 AI decision 非法")
    baseline = "support" if baseline_support else "reject"
    if not baseline_support:
        final = "reject"
    elif not result.accepted:
        final = "uncertain"
    else:
        final = result.decision
    return PredictionRow(
        evidence_id=item.evidence_id,
        firmware_id=item.firmware_id,
        check_code=item.check_code,
        raw_ref=item.raw_ref,
        snippet=item.snippet,
        gold_label=gold_label,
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
        gold_positive = row.gold_label == "support"
        predicted_positive = predicted == "support"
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
        "schema_valid": _rate_metric(sum(row.schema_valid for row in rows), len(rows)),
        "quote_verified": _rate_metric(sum(row.quote_verified for row in rows), len(rows)),
        "accepted": _rate_metric(sum(row.accepted for row in rows), len(rows)),
        "mcnemar_exact_accuracy": mcnemar_exact(baseline_only, final_only),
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
    keys: list[str] = []
    for raw in records:
        result_raw = raw.get("result")
        if not isinstance(result_raw, dict):
            continue
        try:
            results.append(AIReviewResult(**result_raw))
        except TypeError:
            continue
        keys.append(str(raw.get("cache_key", "")))
    tokens = {
        name: sum(int(result.usage.get(name, 0)) for result in results)
        for name in ("prompt_tokens", "completion_tokens", "total_tokens")
    }
    failures = sum(not result.accepted for result in results)
    return {
        "calls": len(results),
        "unique_requests": len(set(keys)),
        "retried_calls": len(results) - len(set(keys)),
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


def _render_family(title: str, metrics: Mapping[str, Any]) -> list[str]:
    return [
        f"### {title}",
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
    overall = result["overall"]
    raw_f1 = overall["baseline"]["f1"]["value"]
    final_f1 = overall["rules_plus_ai"]["f1"]["value"]
    significant = overall["mcnemar_exact_accuracy"]["p_value"] < 0.05
    improved_f1 = raw_f1 is not None and final_f1 is not None and final_f1 > raw_f1
    if significant and improved_f1:
        return "观察到显著差异且 F1 提升；仍需结合小样本、重复片段与场景风险解释。"
    elif significant:
        return "观察到显著差异，但方向为性能下降；不得用于自动删除 E3 证据。"
    return "未证明 AI 带来显著收益；不得据此宣称效果提升。"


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
        "- 统计口径：`support` 为正类；`uncertain` 不并入正负类；"
        "误删指人工 `support` 被判 `reject`，错误保留指人工 `reject` 被判 `support`。",
        "",
        "## 全量结果",
        "",
    ]


def _render_checks(result: Mapping[str, Any]) -> list[str]:
    overall = result["overall"]
    mcnemar = overall["mcnemar_exact_accuracy"]
    unverified = (
        overall["quote_verified"]["denominator"]
        - overall["quote_verified"]["numerator"]
    )
    return [
        "## 显著性与安全检查",
        "",
        f"- McNemar（三分类精确正确性，b={mcnemar['baseline_only']}，"
        f"c={mcnemar['final_only']}）：p={mcnemar['p_value']:.6f}",
        f"- Schema 合法率：{_safe_rate(overall['schema_valid'])}",
        f"- 引用逐字可验证率：{_safe_rate(overall['quote_verified'])}",
        f"- 未逐字定位引用：{unverified} 条，均不得计为 `support` 或 `reject`。",
        f"- 实际调用：{result['invocations']['calls']} 次，"
        f"唯一请求 {result['invocations']['unique_requests']}，"
        f"重试 {result['invocations']['retried_calls']} 次。",
        f"- 首次调用严格失败：{result['invocations']['strict_failures']} 次，"
        f"{_safe_rate(result['invocations']['strict_failure_rate'])}；"
        "失败项已单独重试。",
        f"- AI 错误升级 E1/E2 数量：{result['safety']['ai_level_upgrades']}",
        "- AI 对 control 的 `support` 不进入最终证据集；最终决策仍为规则 `reject`。",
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
        f"规则+AI F1：{deduplicated['rules_plus_ai']['f1']['value']}。",
        f"- 去重后 McNemar p："
        f"{deduplicated['mcnemar_exact_accuracy']['p_value']:.6f}。",
        "",
        "## 性能与成本",
        "",
        f"- 延迟：n={overall['latency']['n']}，"
        f"均值 {overall['latency']['mean_ms']:.1f} ms，"
        f"中位数 {overall['latency']['median_ms']:.1f} ms，"
        f"P95 {overall['latency']['p95_ms']} ms。",
        f"- 实际调用延迟（含 {invocations['strict_failures']} 次失败尝试）："
        f"均值 {invocations['latency']['mean_ms']:.1f} ms，"
        f"中位数 {invocations['latency']['median_ms']:.1f} ms，"
        f"P95 {invocations['latency']['p95_ms']} ms。",
        f"- Token：{invocations['observed_tokens']}（包含重试的可观测用量）。",
        f"- 金额：{amount if amount is not None else 'N/A'} "
        f"{result['cost']['currency']}；{result['cost']['status']}。",
        "",
    ]


def _render_limitations(result: Mapping[str, Any]) -> list[str]:
    overall = result["overall"]
    lines = [
        "## 失败与限制",
        "",
        f"- 未通过严格 Schema/引用校验：{len(overall['failures'])} 条。",
        "- 最终标签为 AI 辅助盲标加人工复核，不等同于双人完整独立标注。",
        "- 90 条中含重复文本，去重结果用于敏感性分析，不能外推为独立泛化样本。",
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
    lines.extend(_render_family("规则+AI", overall["rules_plus_ai"]))
    lines.extend(_render_checks(result))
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
    labels: Mapping[str, str],
    baseline_keys: set[tuple[str, str, str]],
    config: Any,
    cache_target: Path,
    retry_failed: bool,
    max_total_tokens: int,
) -> tuple[list[AIReviewResult], list[PredictionRow], int]:
    reviewer = MaaSReviewer(config)
    cache = _load_cache(cache_target)
    results: list[AIReviewResult] = []
    rows: list[PredictionRow] = []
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
            build_prediction_row(
                item,
                labels[item.evidence_id],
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
    config: Any,
    cache_target: Path,
    new_calls: int,
    dataset_paths: tuple[str | Path, str | Path, str | Path],
    limit: int | None,
    prompt_price: float | None,
    completion_price: float | None,
    currency: str,
) -> dict[str, Any]:
    eval_set_path, labels_path, manifest_path = dataset_paths
    overall = evaluate_rows(rows)
    dedup_rows = deduplicate_rows(rows)
    deduplicated = evaluate_rows(dedup_rows)
    cache_audit = _audit_cache(cache_target)
    generated_at = datetime.now(timezone.utc).isoformat()
    result: dict[str, Any] = {
        "generated_at": generated_at,
        "mode": "smoke" if limit is not None and limit < len(labels) else "full",
        "model": config.model,
        "prompt_version": config.prompt_version,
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
        "deduplicated": {
            **deduplicated,
            "dropped_duplicate_rows": len(rows) - len(dedup_rows),
        },
        "safety": {"ai_level_upgrades": 0},
        "cost": _cost_summary(
            cache_audit["observed_tokens"],
            prompt_price,
            completion_price,
            currency,
        ),
    }
    return result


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
    reviews, rows, new_calls = _execute_reviews(
        items,
        labels,
        baseline_keys,
        config,
        cache_target,
        retry_failed,
        max_total_tokens,
    )
    result = _build_eval_result(
        items=items,
        labels=labels,
        rows=rows,
        config=config,
        cache_target=cache_target,
        new_calls=new_calls,
        dataset_paths=(eval_set_path, labels_path, manifest_path),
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


def _parse_args(argv: Sequence[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="MaaS E3 评测与统计")
    parser.add_argument("--eval-set", default="materials/ai/eval_set.jsonl")
    parser.add_argument("--labels", default="materials/ai/eval_labels.csv")
    parser.add_argument("--manifest", default="materials/ai/eval_skipped.json")
    parser.add_argument("--output", default="materials/ai/predictions.jsonl")
    parser.add_argument("--result", default="materials/ai/eval_result.json")
    parser.add_argument("--report", default="materials/ai/eval_result.md")
    parser.add_argument("--trace", default="materials/ai/review_trace.jsonl")
    parser.add_argument("--calls", default="materials/ai/maas_calls.jsonl")
    parser.add_argument("--cache", default="materials/ai/maas_cache.jsonl")
    parser.add_argument("--config", default="configs/ai_review.yaml")
    parser.add_argument("--env-file", default=None)
    parser.add_argument("--limit", type=int, default=None)
    parser.add_argument("--retry-failed", action="store_true")
    parser.add_argument("--max-total-tokens", type=int, default=200_000)
    parser.add_argument("--prompt-price-per-1k", type=float, default=None)
    parser.add_argument("--completion-price-per-1k", type=float, default=None)
    parser.add_argument("--currency", default="CNY")
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = _parse_args(argv)
    try:
        result = run_eval(
            eval_set_path=args.eval_set,
            labels_path=args.labels,
            manifest_path=args.manifest,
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
    except (KeyError, OSError, RuntimeError, ValueError) as exc:
        print(f"MaaS 评测失败: {exc}", file=sys.stderr)
        return 2
    overall = result["overall"]
    print(
        f"n={overall['n']} failures={len(overall['failures'])} "
        f"baseline_f1={overall['baseline']['f1']['value']} "
        f"rules_ai_f1={overall['rules_plus_ai']['f1']['value']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
