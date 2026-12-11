"""src.exposure 的敞口、保障度与三态判定测试。"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from src.exposure import CheckSpec, assess_exposure, load_checks, main
from src.outcomes import OutcomesDocument, ProbeOutcome, write_outcomes
from src.schema import Evidence, EvidenceLevel, Verdict

CHECKS = [
    CheckSpec("CRIT", "CRED", "Critical check", "Critical", 1.0),
    CheckSpec("HIGH", "UNAUTH", "High check", "High", 0.8),
    CheckSpec("MED", "EGRESS", "Medium check", "Medium", 0.6),
]


def _evidence(
    check_code: str, level: EvidenceLevel, confidence: float, suffix: str = "1"
) -> Evidence:
    return Evidence(
        id=f"E-{check_code}-{suffix}",
        firmware_id="FW-TEST",
        check_code=check_code,
        level=level,
        confidence=confidence,
        raw_ref=f"{check_code}:1",
        detail="测试",
    )


def _outcomes(**statuses: str) -> dict[str, str | ProbeOutcome]:
    return {
        code: (
            ProbeOutcome(
                code,
                "clear",
                probe="test",
                command="pytest",
                raw_ref="tests/test_exposure.py:1",
                observed="测试负向探针完成",
            )
            if status == "clear"
            else status
        )
        for code, status in statuses.items()
    }


def test_all_clear_passes() -> None:
    result = assess_exposure(
        [], CHECKS, _outcomes(CRIT="clear", HIGH="clear", MED="clear")
    )

    assert result.exposure == pytest.approx(0.0)
    assert result.assurance == pytest.approx(1.0)
    assert result.verdict is Verdict.PASS
    assert result.confidence == pytest.approx(1.0)
    assert any("放行" in reason for reason in result.reasons)


def test_all_not_tested_is_conditional_and_zero_confidence() -> None:
    result = assess_exposure(
        [], CHECKS, _outcomes(CRIT="not_tested", HIGH="not_tested", MED="not_tested")
    )

    assert result.exposure == pytest.approx(1.0)
    assert result.assurance == pytest.approx(0.0)
    assert result.verdict is Verdict.CONDITIONAL
    assert result.confidence == pytest.approx(0.0)
    assert any("证据不足" in reason for reason in result.reasons)


def test_all_e3_findings_are_conditional_not_pass() -> None:
    evidence = [_evidence(check.code, EvidenceLevel.E3, 0.5) for check in CHECKS]
    result = assess_exposure(
        evidence, CHECKS, {check.code: "found" for check in CHECKS}
    )

    assert result.exposure == pytest.approx(0.5)
    assert result.assurance == pytest.approx(0.5)
    assert result.verdict is Verdict.CONDITIONAL
    assert any("下限" in reason for reason in result.reasons)
    assert any("证据不足" in reason for reason in result.reasons)


def test_all_e1_findings_are_rejected() -> None:
    evidence = [_evidence(check.code, EvidenceLevel.E1, 0.9) for check in CHECKS]
    result = assess_exposure(
        evidence, CHECKS, {check.code: "found" for check in CHECKS}
    )

    assert result.exposure == pytest.approx(1.0)
    assert result.assurance == pytest.approx(1.0)
    assert result.verdict is Verdict.REJECT
    assert any("红线" in reason for reason in result.reasons)


def test_e1_critical_is_hard_reject_even_if_other_checks_clear() -> None:
    result = assess_exposure(
        [_evidence("CRIT", EvidenceLevel.E1, 0.9)],
        CHECKS,
        _outcomes(CRIT="found", HIGH="clear", MED="clear"),
    )

    assert result.exposure == pytest.approx(1.0 / 2.4)
    assert result.verdict is Verdict.REJECT
    assert result.confidence == pytest.approx(1.0)
    assert result.per_check["CRIT"]["level"] == "E1"


def test_high_e1_is_at_least_conditional() -> None:
    result = assess_exposure(
        [_evidence("HIGH", EvidenceLevel.E1, 0.9)],
        CHECKS,
        _outcomes(CRIT="clear", HIGH="found", MED="clear"),
    )

    assert result.exposure == pytest.approx(0.8 / 2.4)
    assert result.verdict is Verdict.CONDITIONAL
    assert any("下限" in reason for reason in result.reasons)


def test_low_assurance_blocks_pass_even_if_exposure_is_low() -> None:
    result = assess_exposure(
        [],
        CHECKS,
        _outcomes(CRIT="clear", HIGH="not_tested", MED="not_tested"),
    )

    assert result.exposure == pytest.approx(1.4 / 2.4)
    assert result.assurance == pytest.approx(1.0 / 2.4)
    assert result.verdict is Verdict.CONDITIONAL
    assert any("证据不足" in reason for reason in result.reasons)


def test_multiple_evidence_uses_strongest_level() -> None:
    evidence = [
        _evidence("CRIT", EvidenceLevel.E3, 0.4, suffix="weak"),
        _evidence("CRIT", EvidenceLevel.E1, 0.9, suffix="strong"),
    ]
    result = assess_exposure(
        evidence,
        CHECKS,
        _outcomes(CRIT="found", HIGH="clear", MED="clear"),
    )

    assert result.per_check["CRIT"]["level"] == "E1"
    assert result.verdict is Verdict.REJECT
    assert any("CRIT(E1" in reason for reason in result.reasons)


def test_unknown_check_or_inconsistent_status_raises() -> None:
    with pytest.raises(ValueError):
        assess_exposure(
            [_evidence("NOPE", EvidenceLevel.E3, 0.5)], CHECKS
        )
    with pytest.raises(ValueError):
        assess_exposure([], CHECKS, {"NOPE": "not_tested"})
    with pytest.raises(ValueError):
        assess_exposure([], CHECKS, {"CRIT": "found"})
    with pytest.raises(ValueError):
        assess_exposure(
            [_evidence("CRIT", EvidenceLevel.E3, 0.5)], CHECKS, {"CRIT": "clear"}
        )
    with pytest.raises(ValueError, match="ProbeOutcome"):
        assess_exposure([], CHECKS, {"CRIT": "clear"})


def test_pass_requires_every_check_tested() -> None:
    result = assess_exposure(
        [],
        CHECKS,
        _outcomes(CRIT="clear", HIGH="clear", MED="not_tested"),
    )

    assert result.verdict is Verdict.CONDITIONAL
    assert result.assurance > 0.6


def test_policy_controlled_findings_can_still_pass() -> None:
    checks = load_checks()
    controlled = {
        "EGRESS_FIXED_CLOUD_ENDPOINT",
        "EGRESS_UNREGISTERED_THIRD_PARTY",
    }
    evidence = [
        _evidence(code, EvidenceLevel.E1, 0.9)
        for code in sorted(controlled)
    ]
    outcomes = {
        check.code: (
            "found"
            if check.code in controlled
            else ProbeOutcome(
                check.code,
                "clear",
                probe="negative",
                command="pytest",
                raw_ref="tests/test_exposure.py:1",
                observed="negative probe complete",
            )
        )
        for check in checks
    }

    result = assess_exposure(evidence, checks, outcomes)

    assert result.exposure == pytest.approx(0.9 / 7.1)
    assert result.assurance == pytest.approx(1.0)
    assert result.verdict is Verdict.PASS
    assert any("非阻断策略项" in reason for reason in result.reasons)


def test_policy_controlled_check_must_still_be_tested() -> None:
    checks = load_checks()
    outcomes = {
        check.code: ProbeOutcome(
            check.code,
            "clear",
            probe="negative",
            command="pytest",
            raw_ref="tests/test_exposure.py:1",
            observed="negative probe complete",
        )
        for check in checks
    }
    outcomes["EGRESS_FIXED_CLOUD_ENDPOINT"] = "not_tested"

    result = assess_exposure([], checks, outcomes)

    assert result.verdict is Verdict.CONDITIONAL


def test_load_checks_reads_all_nine_baseline_checks() -> None:
    checks = load_checks()

    assert len(checks) == 9
    assert sum(check.weight for check in checks) == pytest.approx(7.1)
    assert {check.code for check in checks} >= {
        "CRED_DEFAULT_ADMIN_WEB",
        "UNAUTH_MGMT_ENDPOINT",
        "EGRESS_FIXED_CLOUD_ENDPOINT",
    }


def test_main_accepts_explicit_outcomes_for_pass_sample(tmp_path: Path) -> None:
    evidence_path = tmp_path / "evidence.json"
    outcomes_path = tmp_path / "outcomes.json"
    output = tmp_path / "decision.json"
    evidence_path.write_text(
        json.dumps({"firmware_id": "CLEAN", "evidence": []}, ensure_ascii=False),
        encoding="utf-8",
    )
    checks = load_checks()
    document = OutcomesDocument(
        firmware_id="CLEAN",
        run_id="probe-1",
        generated_at="2026-12-08T12:00:00+08:00",
        checks={
            check.code: ProbeOutcome(
                check.code,
                "clear",
                probe="test-negative",
                command="pytest",
                raw_ref="tests/test_exposure.py:1",
                observed="测试负向探针完成",
            )
            for check in checks
        },
    )
    write_outcomes(outcomes_path, document)

    assert (
        main(
            [
                str(evidence_path),
                "--firmware-id",
                "CLEAN",
                "--outcomes",
                str(outcomes_path),
                "--output",
                str(output),
            ]
        )
        == 0
    )
    payload = json.loads(output.read_text(encoding="utf-8"))
    assert payload["verdict"] == "pass"
    assert payload["exposure"] == pytest.approx(0.0)
    assert payload["assurance"] == pytest.approx(1.0)
