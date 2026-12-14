"""批次适配器与报告测试。"""

from __future__ import annotations

import json
from copy import deepcopy
from pathlib import Path

import pytest

from src.batch import INPUT_SCHEMA, build_batch_report, main, render_markdown

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def _fixture(tmp_path: Path) -> tuple[Path, dict]:
    tmp_path.mkdir(parents=True, exist_ok=True)
    (tmp_path / "decision.json").write_text(
        json.dumps(
            {
                "firmware_id": "FW-1",
                "verdict": "reject",
                "confidence": 0.9,
                "reasons": ["E1 critical"],
                "evidence_ids": ["E-1"],
            }
        ),
        encoding="utf-8",
    )
    (tmp_path / "evidence.json").write_text(
        json.dumps(
            {
                "firmware_id": "FW-1",
                "evidence": [
                    {
                        "id": "E-1",
                        "firmware_id": "runtime",
                        "check_code": "CRED_DEFAULT_ADMIN_WEB",
                        "level": "E1",
                        "confidence": 0.9,
                        "raw_ref": "raw/response.json",
                        "detail": "default credential accepted",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    (tmp_path / "family.json").write_text(
        json.dumps(
            {
                "anchor": "FW-1",
                "anchor_family": "camera-a",
                "results": [
                    {
                        "firmware_id": "FW-2",
                        "model": "Camera 2",
                        "level": "likely",
                        "action": "retest",
                        "evidence_refs": ["E-1"],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    (tmp_path / "contract.json").write_text("{}", encoding="utf-8")
    payload = {
        "schema": INPUT_SCHEMA,
        "batch_id": "test-batch",
        "sample_capacity": 1,
        "procurement_data": {
            "status": "planning",
            "source_ref": None,
            "note": "not measured",
        },
        "devices": [
            {
                "device_id": "unit-1",
                "family": "camera-a",
                "decision_ref": "decision.json",
                "evidence_ref": "evidence.json",
                "family_impact_ref": "family.json",
                "contract_ref": "contract.json",
                "scenario_sensitivity": 0.8,
                "batch_size": 4,
                "unit_cost": 2.0,
            }
        ],
        "physical_samples": [],
    }
    path = tmp_path / "batch.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path, payload


def test_batch_report_recomputes_decision_and_links_evidence(tmp_path: Path) -> None:
    path, _ = _fixture(tmp_path)

    report = build_batch_report(path)

    assert report["schema"] == "firmware-admission.batch-report/1"
    assert report["summary"]["verdicts"] == {
        "pass": 0,
        "conditional": 0,
        "reject": 1,
    }
    device = report["devices"][0]
    assert device["verdict"] == "reject"
    assert device["evidence_level"] == "E1"
    assert device["evidence_identity"]["item_firmware_ids"] == ["runtime"]
    assert len(device["decision_sha256"]) == 64
    assert device["selected"] is True
    assert report["family_followups"][0]["firmware_id"] == "FW-2"
    assert report["physical_sampling"]["status"] == "not_provided"
    assert report["physical_sampling"]["missing_device_ids"] == ["unit-1"]
    assert "不是 actual 实测来源" in " ".join(report["uncertainty"])
    assert "runtime-a2" not in render_markdown(report)
    assert "test-batch" in render_markdown(report)


def test_cli_output_is_deterministic(tmp_path: Path) -> None:
    path, _ = _fixture(tmp_path)
    first = tmp_path / "first.json"
    second = tmp_path / "second.json"
    markdown = tmp_path / "report.md"

    assert main([str(path), "--output", str(first), "--markdown-output", str(markdown)]) == 0
    assert main([str(path), "--output", str(second)]) == 0
    assert first.read_text(encoding="utf-8") == second.read_text(encoding="utf-8")
    assert markdown.is_file()


def test_cli_returns_failure_code_for_invalid_batch(tmp_path: Path, capsys: pytest.CaptureFixture) -> None:
    path, payload = _fixture(tmp_path)
    payload["schema"] = "wrong"
    path.write_text(json.dumps(payload), encoding="utf-8")

    assert main([str(path), "--output", str(tmp_path / "report.json")]) == 2
    assert "批次报告失败" in capsys.readouterr().err


def test_decision_verdict_must_match_recomputed_exposure(tmp_path: Path) -> None:
    path, payload = _fixture(tmp_path)
    decision = json.loads((tmp_path / "decision.json").read_text(encoding="utf-8"))
    decision["verdict"] = "pass"
    (tmp_path / "decision.json").write_text(json.dumps(decision), encoding="utf-8")
    path.write_text(json.dumps(payload), encoding="utf-8")

    with pytest.raises(ValueError, match="复算为 reject"):
        build_batch_report(path)


def test_missing_input_and_family_anchor_mismatch_are_rejected(tmp_path: Path) -> None:
    path, payload = _fixture(tmp_path)
    payload["devices"][0]["decision_ref"] = "missing.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(ValueError, match="decision_ref 不存在"):
        build_batch_report(path)

    path, payload = _fixture(tmp_path / "anchor")
    family = json.loads((tmp_path / "anchor" / "family.json").read_text(encoding="utf-8"))
    family["anchor"] = "OTHER"
    (tmp_path / "anchor" / "family.json").write_text(json.dumps(family), encoding="utf-8")
    path.write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(ValueError, match="同族锚点"):
        build_batch_report(path)


def test_physical_sample_must_reference_known_device(tmp_path: Path) -> None:
    path, payload = _fixture(tmp_path)
    payload["physical_samples"] = [
        {
            "sample_id": "sample-1",
            "device_id": "unknown",
            "decision_ref": "decision.json",
        }
    ]
    path.write_text(json.dumps(payload), encoding="utf-8")

    with pytest.raises(ValueError, match="不在批次候选中"):
        build_batch_report(path)


def test_explicit_physical_sample_completes_selected_coverage(tmp_path: Path) -> None:
    path, payload = _fixture(tmp_path)
    payload["physical_samples"] = [
        {
            "sample_id": "sample-1",
            "device_id": "unit-1",
            "decision_ref": "decision.json",
            "note": "synthetic test fixture",
        }
    ]
    path.write_text(json.dumps(payload), encoding="utf-8")

    report = build_batch_report(path)

    assert report["physical_sampling"]["status"] == "complete"
    assert report["physical_sampling"]["missing_device_ids"] == []
    assert report["physical_sampling"]["results"][0]["firmware_id"] == "FW-1"


def test_physical_sample_can_reference_structured_outcomes_only(tmp_path: Path) -> None:
    path, payload = _fixture(tmp_path)
    (tmp_path / "outcomes.json").write_text(
        json.dumps(
            {
                "schema": "firmware-admission.outcomes/1",
                "firmware_id": "FW-1",
                "run_id": "sample-run",
                "generated_at": "2026-12-14T12:00:00+08:00",
                "checks": {
                    "CRED_DEFAULT_ADMIN_WEB": {
                        "status": "not_tested",
                        "probe": "",
                        "command": "",
                        "raw_ref": "",
                        "observed": "",
                        "reason": "not run",
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    payload["physical_samples"] = [
        {
            "sample_id": "sample-1",
            "device_id": "unit-1",
            "outcomes_ref": "outcomes.json",
        }
    ]
    path.write_text(json.dumps(payload), encoding="utf-8")

    report = build_batch_report(path)

    result = report["physical_sampling"]["results"][0]
    assert result["verdict"] is None
    assert result["outcome_counts"] == {"clear": 0, "found": 0, "not_tested": 1}


def test_actual_procurement_source_is_hashed(tmp_path: Path) -> None:
    path, payload = _fixture(tmp_path)
    (tmp_path / "inventory.csv").write_text("model,units\ncamera,4\n", encoding="utf-8")
    payload["procurement_data"] = {
        "status": "actual",
        "source_ref": "inventory.csv",
    }
    path.write_text(json.dumps(payload), encoding="utf-8")

    report = build_batch_report(path)

    procurement = report["input"]["procurement_data"]
    assert procurement["status"] == "actual"
    assert len(procurement["source_sha256"]) == 64


def test_actual_procurement_requires_source_and_duplicate_devices_fail(
    tmp_path: Path,
) -> None:
    path, payload = _fixture(tmp_path)
    payload["procurement_data"] = {"status": "actual", "source_ref": None}
    path.write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(ValueError, match="必须提供 source_ref"):
        build_batch_report(path)

    path, payload = _fixture(tmp_path / "duplicate")
    payload["devices"].append(deepcopy(payload["devices"][0]))
    path.write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(ValueError, match="device_id 重复"):
        build_batch_report(path)


def test_repository_example_batch_uses_real_decision_and_family_artifacts() -> None:
    input_path = PROJECT_ROOT / "materials" / "sampling" / "example-batch-input.json"
    report = build_batch_report(input_path)
    committed = json.loads(
        (PROJECT_ROOT / "materials" / "sampling" / "example-batch-report.json").read_text(
            encoding="utf-8"
        )
    )

    assert report == committed
    assert report["summary"]["device_count"] == 2
    assert report["summary"]["family_followup_count"] == 2
    assert {item["firmware_id"] for item in report["devices"]} == {"A2", "R3"}
    assert report["input"]["procurement_data"]["status"] == "synthetic-example"
