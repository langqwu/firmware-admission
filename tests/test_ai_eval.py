from __future__ import annotations

import pytest

from src.ai_eval import (
    EvalItem,
    PredictionRow,
    build_prediction_row,
    deduplicate_rows,
    evaluate_rows,
    mcnemar_exact,
    prediction_from_dict,
    select_evenly_spaced,
    wilson_interval,
)
from src.ai_review import AIReviewResult


def _item(evidence_id: str = "EVAL-0001") -> EvalItem:
    return EvalItem(
        evidence_id=evidence_id,
        firmware_id="FW",
        check_code="UNAUTH_MGMT_ENDPOINT",
        raw_ref="www/test.asp:1",
        snippet="/goform/test",
        context="未认证访问管理接口",
    )


def _result(decision: str) -> AIReviewResult:
    return AIReviewResult(
        evidence_id="EVAL-0001",
        decision=decision,
        grounded_quote="" if decision == "uncertain" else "/goform/test",
        reason="test",
        confidence=0.9,
        accepted=decision != "uncertain",
        model="m",
        prompt_version="v1",
        latency_ms=10,
        usage={"prompt_tokens": 20, "completion_tokens": 10, "total_tokens": 30},
        schema_valid=True,
        quote_verified=decision != "uncertain",
    )


def _row(
    evidence_id: str,
    gold: str,
    baseline: str,
    ai: str,
    final: str,
    snippet: str = "unique",
) -> PredictionRow:
    return PredictionRow(
        evidence_id=evidence_id,
        firmware_id="FW",
        check_code="UNAUTH_MGMT_ENDPOINT",
        raw_ref=f"www/{evidence_id}.asp:1",
        snippet=snippet,
        gold_label=gold,
        baseline_decision=baseline,
        ai_decision=ai,
        final_decision=final,
        accepted=ai != "uncertain",
        schema_valid=True,
        quote_verified=ai != "uncertain",
        latency_ms=10,
        usage={"total_tokens": 30},
        request_id="",
        input_sha256="",
        error="",
    )


def test_wilson_interval_known_counts() -> None:
    low, high = wilson_interval(8, 10)

    assert low == pytest.approx(0.490162, abs=1e-6)
    assert high == pytest.approx(0.943318, abs=1e-6)
    assert wilson_interval(0, 0) == (None, None)


def test_mcnemar_exact_known_counts() -> None:
    result = mcnemar_exact(1, 9)

    assert result["discordant"] == 10
    assert result["p_value"] == pytest.approx(0.021484375)


def test_ai_cannot_upgrade_rule_control() -> None:
    row = build_prediction_row(_item(), "reject", _result("support"), False)

    assert row.baseline_decision == "reject"
    assert row.ai_decision == "support"
    assert row.final_decision == "reject"


def test_evaluate_rows_counts_wrong_deletion_and_uncertain() -> None:
    rows = [
        _row("A", "support", "support", "reject", "reject"),
        _row("B", "support", "support", "uncertain", "uncertain"),
        _row("C", "support", "support", "support", "support"),
        _row("D", "reject", "reject", "reject", "reject"),
        _row("E", "reject", "reject", "support", "reject"),
    ]

    metrics = evaluate_rows(rows)["rules_plus_ai"]

    assert metrics["n"] == 5
    assert metrics["precision"]["numerator"] == 1
    assert metrics["precision"]["denominator"] == 1
    assert metrics["recall"]["numerator"] == 1
    assert metrics["recall"]["denominator"] == 3
    assert metrics["wrongly_deleted_evidence"]["count"] == 1
    assert metrics["wrongly_retained_noise"]["count"] == 0
    assert metrics["uncertain"]["count"] == 1
    assert metrics["f1"]["value"] == pytest.approx(0.5)


def test_deduplicate_rows_keeps_first_occurrence() -> None:
    rows = [
        _row("A", "support", "support", "support", "support", "same  text"),
        _row("B", "support", "support", "support", "support", "same text"),
        _row("C", "reject", "reject", "reject", "reject", "different"),
    ]

    deduplicated = deduplicate_rows(rows)

    assert [row.evidence_id for row in deduplicated] == ["A", "C"]


def test_select_evenly_spaced_includes_endpoints() -> None:
    items = [_item(f"EVAL-{index:04d}") for index in range(1, 91)]

    selected = select_evenly_spaced(items, 5)

    assert [item.evidence_id for item in selected] == [
        "EVAL-0001",
        "EVAL-0023",
        "EVAL-0045",
        "EVAL-0067",
        "EVAL-0090",
    ]


def test_prediction_round_trip_rejects_unknown_decision() -> None:
    row = _row("A", "support", "support", "support", "support")

    assert prediction_from_dict(row.to_dict()) == row

    raw = row.to_dict()
    raw["final_decision"] = "pass"
    with pytest.raises(ValueError, match="final_decision"):
        prediction_from_dict(raw)
