"""批次实物抽检优先级测试。"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from src.sampling import load_sampling_batch, main, plan_sampling


def _candidate(
    device_id: str,
    *,
    family: str,
    verdict: str,
    exposure: float,
    assurance: float,
    level: str | None,
    sensitivity: float = 0.0,
    batch_size: int = 1,
    cost: float = 1.0,
    family_candidates: list[dict[str, str]] | None = None,
) -> dict:
    return {
        "device_id": device_id,
        "firmware_id": f"FW-{device_id}",
        "family": family,
        "verdict": verdict,
        "exposure": exposure,
        "assurance": assurance,
        "evidence_level": level,
        "scenario_sensitivity": sensitivity,
        "batch_size": batch_size,
        "unit_cost": cost,
        "family_candidates": family_candidates or [],
        "per_check": {
            "CRED_DEFAULT_ADMIN_WEB": {
                "status": "found" if "reject" in verdict else "clear"
            }
        },
    }


def test_reject_with_family_and_low_assurance_ranks_first(tmp_path: Path) -> None:
    path = tmp_path / "batch.json"
    path.write_text(
        json.dumps(
            {
                "batch_id": "campus-batch",
                "sample_capacity": 2,
                "candidates": [
                    _candidate(
                        "clean",
                        family="camera-a",
                        verdict="pass",
                        exposure=0.05,
                        assurance=0.95,
                        level="E2",
                    ),
                    _candidate(
                        "risky",
                        family="camera-b",
                        verdict="reject",
                        exposure=0.9,
                        assurance=0.3,
                        level="E1",
                        sensitivity=0.8,
                        batch_size=200,
                        family_candidates=[
                            {"firmware_id": "FW-old", "level": "confirmed"}
                        ],
                    ),
                ],
            }
        ),
        encoding="utf-8",
    )
    _, capacity, candidates = load_sampling_batch(path)
    plan = plan_sampling(candidates, batch_id="campus-batch", sample_capacity=capacity)

    assert plan["order"][0]["device_id"] == "risky"
    assert plan["order"][0]["selected"] is True
    assert "default-credential" in plan["order"][0]["risk_tags"]
    assert "low-assurance" in plan["order"][0]["uncertainty"]
    assert plan["method"]["statistical_confidence_interval"] is None


def test_capacity_covers_families_before_filling_by_priority(tmp_path: Path) -> None:
    path = tmp_path / "batch.json"
    path.write_text(
        json.dumps(
            {
                "batch_id": "mixed",
                "candidates": [
                    _candidate(
                        "a-high",
                        family="family-a",
                        verdict="reject",
                        exposure=0.9,
                        assurance=0.8,
                        level="E1",
                        cost=2.0,
                    ),
                    _candidate(
                        "a-low",
                        family="family-a",
                        verdict="conditional",
                        exposure=0.5,
                        assurance=0.7,
                        level="E2",
                    ),
                    _candidate(
                        "b-mid",
                        family="family-b",
                        verdict="conditional",
                        exposure=0.6,
                        assurance=0.4,
                        level="E3",
                    ),
                ],
            }
        ),
        encoding="utf-8",
    )
    _, _, candidates = load_sampling_batch(path)
    plan = plan_sampling(candidates, batch_id="mixed", sample_capacity=2)

    assert plan["selected"] == ["a-high", "b-mid"]
    assert plan["coverage"]["covered_families"] == ["family-a", "family-b"]
    assert plan["cost"]["selected"] == pytest.approx(3.0)
    assert plan["order"][0]["cumulative_selected_cost"] == pytest.approx(2.0)


def test_cli_writes_deterministic_plan(tmp_path: Path) -> None:
    source = tmp_path / "batch.json"
    source.write_text(
        json.dumps(
            {
                "batch_id": "deterministic",
                "sample_capacity": 1,
                "candidates": [
                    _candidate(
                        "b",
                        family="f-b",
                        verdict="conditional",
                        exposure=0.4,
                        assurance=0.8,
                        level="E2",
                    ),
                    _candidate(
                        "a",
                        family="f-a",
                        verdict="conditional",
                        exposure=0.4,
                        assurance=0.8,
                        level="E2",
                    ),
                ],
            }
        ),
        encoding="utf-8",
    )
    out1, out2 = tmp_path / "one.json", tmp_path / "two.json"

    assert main([str(source), "--output", str(out1)]) == 0
    assert main([str(source), "--output", str(out2)]) == 0
    assert out1.read_text(encoding="utf-8") == out2.read_text(encoding="utf-8")


@pytest.mark.parametrize(
    ("field", "value", "message"),
    [
        ("exposure", 1.2, "exposure"),
        ("batch_size", 0, "batch_size"),
        ("unit_cost", 0, "unit_cost"),
        ("verdict", "unknown", "verdict"),
        ("evidence_level", "E4", "evidence_level"),
        ("scenario_sensitivity", -0.1, "scenario_sensitivity"),
    ],
)
def test_invalid_candidate_fields_are_rejected(
    tmp_path: Path,
    field: str,
    value: object,
    message: str,
) -> None:
    item = _candidate(
        "bad",
        family="family",
        verdict="conditional",
        exposure=0.4,
        assurance=0.6,
        level="E2",
    )
    item[field] = value
    path = tmp_path / "bad.json"
    path.write_text(json.dumps({"candidates": [item]}), encoding="utf-8")

    with pytest.raises(ValueError, match=message):
        load_sampling_batch(path)


def test_missing_source_ref_and_duplicate_device_are_rejected(tmp_path: Path) -> None:
    item = _candidate(
        "dup",
        family="family",
        verdict="conditional",
        exposure=0.4,
        assurance=0.6,
        level="E2",
    )
    duplicate = tmp_path / "duplicate.json"
    duplicate.write_text(json.dumps({"candidates": [item, item]}), encoding="utf-8")
    missing = tmp_path / "missing.json"
    item["source_ref"] = "not-found.json"
    missing.write_text(json.dumps({"candidates": [item]}), encoding="utf-8")

    with pytest.raises(ValueError, match="device_id"):
        load_sampling_batch(duplicate)
    with pytest.raises(ValueError, match="source_ref"):
        load_sampling_batch(missing)


def test_decision_ref_and_verdict_are_preserved_in_plan(tmp_path: Path) -> None:
    decision = tmp_path / "decision.json"
    decision.write_text("{}", encoding="utf-8")
    item = _candidate(
        "traceable",
        family="family",
        verdict="reject",
        exposure=0.4,
        assurance=0.6,
        level="E2",
    )
    item["decision_ref"] = "decision.json"
    path = tmp_path / "batch.json"
    path.write_text(json.dumps({"candidates": [item]}), encoding="utf-8")

    _, _, candidates = load_sampling_batch(path)
    plan = plan_sampling(candidates, batch_id="traceable")

    assert plan["order"][0]["decision_ref"] == "decision.json"
    assert len(plan["order"][0]["decision_sha256"]) == 64
    assert plan["order"][0]["verdict"] == "reject"
    assert plan["coverage"]["high_risk_families"] == ["family"]
