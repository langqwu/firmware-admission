from __future__ import annotations

import hashlib
import json
import os
import shutil
from dataclasses import replace
from pathlib import Path

import pytest

import src.pass_gate as pass_gate_module
from src.exposure import ExposureResult, load_checks, main as exposure_main
from src.outcomes import OutcomesDocument, ProbeOutcome, write_outcomes
from src.pass_gate import (
    EnvironmentFidelity,
    GateStatus,
    PassGateContext,
    _merge_pass_gate_result,
    build_scenario_coverage_from_run_dirs,
    _evaluate_loaded_context,
    evaluate_and_apply_pass_gate_from_path,
    evaluate_pass_gate_from_path,
    load_pass_gate_context,
)
from src.schema import Evidence, EvidenceLevel, Verdict
from src.shadownet.risk_matrix import CoverageStatus

CONTRACT_FIXTURE = (
    Path(__file__).resolve().parents[1]
    / "materials"
    / "contracts"
    / "dcs-runtime"
)
_BASE_CONTEXT: PassGateContext | None = None


def _coverage(*, satisfied: bool = True) -> CoverageStatus:
    required = ("card-a", "card-b", "card-c")
    return CoverageStatus(
        gate="P0",
        required_card_ids=required,
        valid_executed_card_ids=required if satisfied else ("card-a",),
        missing_card_ids=() if satisfied else required[1:],
        not_ready_card_ids=(),
        invalid_receipts=(),
        coverage_satisfied=satisfied,
    )


def _context(**overrides) -> PassGateContext:
    assert _BASE_CONTEXT is not None
    values: dict[str, object] = {
        "scenario_coverage": _coverage(),
        "evidence_refs": {
            **_BASE_CONTEXT.evidence_refs,
            "scenario_coverage": (
                f"card-a/card-run.json#sha256={'d' * 64}",
                f"card-b/card-run.json#sha256={'e' * 64}",
                f"card-c/card-run.json#sha256={'f' * 64}",
            ),
        },
    }
    values.update(overrides)
    return replace(_BASE_CONTEXT, **values)


def _write_pass_gate_bundle(
    tmp_path: Path,
    *,
    environment_fidelity: str = "firmae",
) -> tuple[Path, Path]:
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    firmware = evidence / "firmware.bin"
    firmware.write_bytes(b"controlled firmware")
    firmware_sha = hashlib.sha256(firmware.read_bytes()).hexdigest()
    (evidence / "artifact-manifest.json").write_text(
        json.dumps(
            {
                "schema": "firmware-admission.artifact-manifest/1",
                "firmware": {
                    "path": "firmware.bin",
                    "sha256": firmware_sha,
                    "source_url": "https://vendor.example/fw.bin",
                },
                "files": [{"path": "firmware.bin", "sha256": firmware_sha}],
            }
        ),
        encoding="utf-8",
    )
    (evidence / "userland.json").write_text(
        json.dumps(
            {
                "schema": "firmware-admission.userland-evidence/1",
                "userland_reached": True,
                "observed": "controlled prompt reached",
            }
        ),
        encoding="utf-8",
    )
    (evidence / "service.json").write_text(
        json.dumps(
            {
                "schema": "firmware-admission.service-probe/1",
                "name": "web",
                "host": "192.168.0.1",
                "port": 80,
                "protocol": "tcp",
                "reachable": True,
                "observed": "HTTP 200",
            }
        ),
        encoding="utf-8",
    )
    (evidence / "environment.json").write_text(
        json.dumps(
            {
                "schema": "firmware-admission.environment-evidence/1",
                "environment_fidelity": environment_fidelity,
                "userland_reached": True,
                "userland_raw_ref": "userland.json",
                "services": [
                    {
                        "name": "web",
                        "host": "192.168.0.1",
                        "port": 80,
                        "protocol": "tcp",
                        "reachable": True,
                        "raw_ref": "service.json",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    for name in ("run-1.jsonl", "run-2.jsonl", "run-3.jsonl"):
        run_id = name.removesuffix(".jsonl")
        (evidence / name).write_text(
            json.dumps(
                {
                    "schema": "firmware-admission.stability-run/1",
                    "run_id": run_id,
                    "endpoints": ["example.test:443"],
                    "key_services": [{"name": "web", "reachable": True}],
                }
            )
            + "\n",
            encoding="utf-8",
        )
    (evidence / "stability.json").write_text(
        json.dumps(
            {
                "schema": "firmware-admission.stability-evidence/1",
                "run_ids": ["run-1", "run-2", "run-3"],
                "endpoint_sets": [
                    ["example.test:443"],
                    ["example.test:443"],
                    ["example.test:443"],
                ],
                "endpoint_jaccard": 1.0,
                "key_services": [{"name": "web", "stable": True}],
                "raw_refs": ["run-1.jsonl", "run-2.jsonl", "run-3.jsonl"],
            }
        ),
        encoding="utf-8",
    )
    contract_dir = evidence / "contract"
    shutil.copytree(CONTRACT_FIXTURE, contract_dir)
    (evidence / "identity.json").write_text(
        json.dumps(
            {
                "schema": "firmware-admission.identity-evidence/1",
                "conflicts": [],
                "contract_dir": "contract",
                "assessed_at": "2026-12-08T04:00:00+00:00",
            }
        ),
        encoding="utf-8",
    )
    (evidence / "replay.json").write_text(
        json.dumps(
            {
                "schema": "firmware-admission.security-run/1",
                "mode": "replay",
                "command": "nft replay",
                "status": "success",
                "observed": "permit and deny counters observed",
                "counts": {"permit": 1, "deny": 2},
            }
        ),
        encoding="utf-8",
    )
    (evidence / "rollback.json").write_text(
        json.dumps(
            {
                "schema": "firmware-admission.security-run/1",
                "mode": "rollback",
                "command": "nft rollback",
                "status": "success",
                "observed": "temporary rules removed and baseline restored",
                "removed_rules": 3,
                "invariant_restored": True,
            }
        ),
        encoding="utf-8",
    )
    (evidence / "security.json").write_text(
        json.dumps(
            {
                "schema": "firmware-admission.security-rollback-evidence/1",
                "policy_replay": {
                    "passed": True,
                    "command": "nft replay",
                    "raw_ref": "replay.json",
                },
                "rollback": {
                    "passed": True,
                    "command": "nft rollback",
                    "raw_ref": "rollback.json",
                },
            }
        ),
        encoding="utf-8",
    )
    context = {
        "schema": "firmware-admission.pass-gate-context/2",
        "evidence_root": "evidence",
        "scenario_gate": "P0",
        "scenario_run_dirs": [],
        "evidence": {
            "artifact_manifest": "artifact-manifest.json",
            "environment": "environment.json",
            "stability": "stability.json",
            "identity": "identity.json",
            "security": "security.json",
        },
    }
    context_path = tmp_path / "context.json"
    context_path.write_text(json.dumps(context), encoding="utf-8")
    return context_path, evidence


@pytest.fixture(autouse=True)
def _loaded_context(tmp_path_factory: pytest.TempPathFactory) -> PassGateContext:
    global _BASE_CONTEXT
    root = tmp_path_factory.mktemp("valid-pass-gate-bundle")
    context_path, _ = _write_pass_gate_bundle(root)
    _BASE_CONTEXT = load_pass_gate_context(context_path)
    yield _BASE_CONTEXT
    _BASE_CONTEXT = None


def _rewrite_manifest(contract_dir: Path) -> None:
    lines = []
    for path in sorted(contract_dir.iterdir(), key=lambda item: item.name):
        if path.name == "manifest.sha256":
            continue
        lines.append(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}\n")
    (contract_dir / "manifest.sha256").write_text(
        "".join(lines), encoding="utf-8"
    )


def _pass_result() -> ExposureResult:
    per_check = {
        code: {
            "status": "clear",
            "severity": "High",
            "level": None,
        }
        for code in ("A", "B", "C")
    }
    return ExposureResult(
        exposure=0.0,
        assurance=1.0,
        verdict=Verdict.PASS,
        confidence=1.0,
        reasons=["放行"],
        per_check=per_check,
    )


def test_all_six_gates_allow_pass() -> None:
    gate = _evaluate_loaded_context(_pass_result(), _context(), [])

    assert gate.verdict is Verdict.PASS
    assert len(gate.gates) == 6
    assert all(item.status is GateStatus.PASS for item in gate.gates)
    assert gate.coordinate.scenario_coverage == 1.0
    assert gate.reasons == ()


def test_pass_requires_traceable_gate_evidence() -> None:
    gate = _evaluate_loaded_context(
        _pass_result(), _context(evidence_refs={}), []
    )

    assert gate.verdict is Verdict.REJECT
    assert {
        item.gate_id
        for item in gate.gates
        if item.status is not GateStatus.PASS
    } == {
        "artifact_integrity",
        "environment_fidelity",
        "scenario_coverage",
        "behavior_stability",
        "identity_policy_source",
        "deterministic_security_rollback",
    }


def test_artifact_ref_must_match_firmware_and_manifest_hashes() -> None:
    gate = _evaluate_loaded_context(
        _pass_result(),
        _context(
            evidence_refs={
                **_context().evidence_refs,
                "artifact_integrity": (
                    f"other.bin#sha256={'c' * 64}",
                ),
            }
        ),
        [],
    )

    assert gate.verdict is Verdict.CONDITIONAL
    artifact = next(
        item for item in gate.gates if item.gate_id == "artifact_integrity"
    )
    assert artifact.status is GateStatus.CONDITIONAL
    assert any("SHA-256" in reason for reason in artifact.reasons)


@pytest.mark.parametrize(
    ("overrides", "failed_gate"),
    [
        ({"source_url": ""}, "artifact_integrity"),
        (
            {"environment_fidelity": EnvironmentFidelity.STUB},
            "environment_fidelity",
        ),
        ({"scenario_coverage": _coverage(satisfied=False)}, "scenario_coverage"),
        ({"stability_runs": 2}, "behavior_stability"),
        ({"key_service_stable": False}, "behavior_stability"),
        ({"rollback_ok": False}, "deterministic_security_rollback"),
    ],
)
def test_single_gate_failure_downgrades_pass(
    overrides: dict[str, object], failed_gate: str
) -> None:
    gate = _evaluate_loaded_context(_pass_result(), _context(**overrides), [])
    final = _merge_pass_gate_result(_pass_result(), gate)

    assert gate.verdict is Verdict.CONDITIONAL
    assert final.verdict is Verdict.CONDITIONAL
    failed = {item.gate_id for item in gate.gates if item.status is not GateStatus.PASS}
    assert failed_gate in failed


def test_multiple_gate_failures_keep_all_reasons() -> None:
    context = _context(
        source_url="",
        environment_fidelity=EnvironmentFidelity.STATIC,
        stability_runs=0,
    )
    gate = _evaluate_loaded_context(_pass_result(), context, [])

    assert gate.verdict is Verdict.CONDITIONAL
    assert len(gate.reasons) >= 3
    assert any("URL" in reason for reason in gate.reasons)
    assert any("环境保真度" in reason for reason in gate.reasons)
    assert any("独立重置" in reason for reason in gate.reasons)


def test_not_tested_blocks_pass() -> None:
    result = replace(
        _pass_result(),
        verdict=Verdict.CONDITIONAL,
        per_check={
            "A": {"status": "not_tested", "severity": "High", "level": None}
        },
    )
    gate = _evaluate_loaded_context(result, _context(), [])

    assert gate.verdict is Verdict.CONDITIONAL
    security = next(
        item
        for item in gate.gates
        if item.gate_id == "deterministic_security_rollback"
    )
    assert security.status is GateStatus.CONDITIONAL
    assert any("not_tested" in reason for reason in security.reasons)


def test_any_found_blocks_pass_even_without_critical_e1_e2() -> None:
    result = replace(
        _pass_result(),
        per_check={
            "A": {"status": "found", "severity": "High", "level": "E3"}
        },
    )
    gate = _evaluate_loaded_context(result, _context(), [])

    assert gate.verdict is Verdict.CONDITIONAL
    security = next(
        item
        for item in gate.gates
        if item.gate_id == "deterministic_security_rollback"
    )
    assert security.status is GateStatus.CONDITIONAL
    assert any("found" in reason for reason in security.reasons)


def test_policy_controlled_found_can_keep_pass() -> None:
    result = replace(
        _pass_result(),
        per_check={
            "EGRESS_FIXED_CLOUD_ENDPOINT": {
                "status": "found",
                "severity": "Medium",
                "level": "E1",
                "pass_blocking": False,
            }
        },
    )
    gate = _evaluate_loaded_context(result, _context(), [])

    assert gate.verdict is Verdict.PASS
    security = next(
        item
        for item in gate.gates
        if item.gate_id == "deterministic_security_rollback"
    )
    assert security.status is GateStatus.PASS
    assert any("非阻断策略项" in reason for reason in security.reasons)


def test_policy_controlled_found_requires_rollback() -> None:
    result = replace(
        _pass_result(),
        per_check={
            "EGRESS_FIXED_CLOUD_ENDPOINT": {
                "status": "found",
                "severity": "Medium",
                "level": "E1",
                "pass_blocking": False,
            }
        },
    )
    gate = _evaluate_loaded_context(
        result,
        _context(rollback_ok=False),
        [],
    )

    assert gate.verdict is Verdict.CONDITIONAL
    security = next(
        item
        for item in gate.gates
        if item.gate_id == "deterministic_security_rollback"
    )
    assert any("回滚" in reason for reason in security.reasons)


def test_critical_e1_rejects_even_when_other_gates_pass() -> None:
    result = replace(
        _pass_result(),
        verdict=Verdict.REJECT,
        per_check={
            "CRIT": {
                "status": "found",
                "severity": "Critical",
                "level": "E1",
            }
        },
    )
    gate = _evaluate_loaded_context(result, _context(), [])

    assert gate.verdict is Verdict.REJECT
    security = next(
        item
        for item in gate.gates
        if item.gate_id == "deterministic_security_rollback"
    )
    assert security.status is GateStatus.REJECT
    assert any("Critical" in reason for reason in security.reasons)


def test_identity_conflict_rejects() -> None:
    gate = _evaluate_loaded_context(
        _pass_result(), _context(identity_conflict=True), []
    )

    assert gate.verdict is Verdict.REJECT
    identity = next(
        item for item in gate.gates if item.gate_id == "identity_policy_source"
    )
    assert identity.status is GateStatus.REJECT


def test_untrusted_manufacturer_expansion_rejects() -> None:
    context = _context(
        policy_origin="manufacturer-mud",
        policy_expansion_requested=True,
        signature_verified=False,
    )
    gate = _evaluate_loaded_context(_pass_result(), context, [])

    assert gate.verdict is Verdict.REJECT


def test_unapproved_organization_expansion_is_conditional() -> None:
    context = _context(
        policy_origin="organization-policy",
        policy_expansion_requested=True,
        approval_status="pending",
    )
    gate = _evaluate_loaded_context(_pass_result(), context, [])

    assert gate.verdict is Verdict.CONDITIONAL
    identity = next(
        item for item in gate.gates if item.gate_id == "identity_policy_source"
    )
    assert identity.status is GateStatus.CONDITIONAL


def test_invalid_scenario_receipt_is_rejected() -> None:
    coverage = replace(
        _coverage(),
        invalid_receipts=("card-a: manifest 校验失败",),
        coverage_satisfied=False,
    )
    gate = _evaluate_loaded_context(
        _pass_result(), _context(scenario_coverage=coverage), []
    )

    assert gate.verdict is Verdict.REJECT


def test_inconsistent_scenario_coverage_claim_is_rejected() -> None:
    coverage = replace(
        _coverage(satisfied=False),
        coverage_satisfied=True,
    )
    gate = _evaluate_loaded_context(
        _pass_result(), _context(scenario_coverage=coverage), []
    )

    assert gate.verdict is Verdict.REJECT


def test_apply_never_upgrades_conditional_or_changes_scores() -> None:
    result = replace(
        _pass_result(),
        exposure=0.42,
        assurance=0.7,
        verdict=Verdict.CONDITIONAL,
    )
    gate = _evaluate_loaded_context(result, _context(), [])
    final = _merge_pass_gate_result(result, gate)

    assert final.verdict is Verdict.CONDITIONAL
    assert final.exposure == result.exposure
    assert final.assurance == result.assurance


def test_gate_reject_downgrades_raw_conditional_to_reject() -> None:
    result = replace(_pass_result(), verdict=Verdict.CONDITIONAL)
    gate = _evaluate_loaded_context(
        result, _context(identity_conflict=True), []
    )
    final = _merge_pass_gate_result(result, gate)

    assert final.verdict is Verdict.REJECT


def test_evidence_coordinate_uses_strongest_level() -> None:
    evidence = [
        Evidence(
            id="E3",
            firmware_id="FW",
            check_code="EGRESS_FIXED_CLOUD_ENDPOINT",
            level=EvidenceLevel.E3,
            confidence=0.5,
            raw_ref="config:1",
        ),
        Evidence(
            id="E2",
            firmware_id="FW",
            check_code="UNAUTH_INFO_DISCLOSURE",
            level=EvidenceLevel.E2,
            confidence=0.7,
            raw_ref="flows.jsonl#flow=1",
        ),
    ]
    gate = _evaluate_loaded_context(_pass_result(), _context(), evidence)

    assert gate.coordinate.evidence_level is EvidenceLevel.E2
    assert gate.coordinate.environment_fidelity is EnvironmentFidelity.FIRMAE


def test_load_context_derives_six_gates_and_evidence_hashes(
    tmp_path: Path,
) -> None:
    context_path, evidence = _write_pass_gate_bundle(tmp_path)

    context = load_pass_gate_context(context_path)

    assert context.scenario_coverage.coverage_satisfied is False
    assert context.scenario_coverage.required_card_ids
    assert set(context.gate_evidence) == {
        "artifact_integrity",
        "environment_fidelity",
        "scenario_coverage",
        "behavior_stability",
        "identity_policy_source",
        "deterministic_security_rollback",
    }
    assert context.evidence_refs["environment_fidelity"][0].startswith(
        "environment.json#sha256="
    )
    assert (
        context.firmware_sha256
        == hashlib.sha256((evidence / "firmware.bin").read_bytes()).hexdigest()
    )
    gate = _evaluate_loaded_context(_pass_result(), context, [])
    assert gate.verdict is Verdict.CONDITIONAL
    assert gate.coordinate.scenario_coverage == 0.0


def test_public_api_has_no_object_level_production_evaluator() -> None:
    assert "evaluate_pass_gate" not in pass_gate_module.__all__
    assert not hasattr(pass_gate_module, "evaluate_pass_gate")
    assert "evaluate_pass_gate_from_path" in pass_gate_module.__all__
    assert "apply_pass_gate" not in pass_gate_module.__all__
    assert not hasattr(pass_gate_module, "apply_pass_gate")
    assert "evaluate_and_apply_pass_gate_from_path" in pass_gate_module.__all__


def test_replacing_loaded_context_cannot_change_path_verdict(
    tmp_path: Path,
) -> None:
    context_path, _ = _write_pass_gate_bundle(tmp_path)
    loaded = load_pass_gate_context(context_path)
    replaced = replace(
        loaded,
        scenario_coverage=_coverage(),
        environment_fidelity=EnvironmentFidelity.FIRMAE,
        userland_reached=True,
        target_service_reachable=True,
        key_service_stable=True,
        policy_replay_ok=True,
        rollback_ok=True,
    )

    assert replaced.scenario_coverage.coverage_satisfied is True
    gate = evaluate_pass_gate_from_path(_pass_result(), context_path, [])
    assert gate.verdict is Verdict.CONDITIONAL
    assert gate.coordinate.scenario_coverage == 0.0


def test_evaluate_from_path_uses_verified_loader(tmp_path: Path) -> None:
    context_path, _ = _write_pass_gate_bundle(tmp_path)

    gate = evaluate_pass_gate_from_path(_pass_result(), context_path, [])

    assert gate.verdict is Verdict.CONDITIONAL
    assert len(gate.gates) == 6


def test_path_level_merge_uses_loaded_verdict(tmp_path: Path) -> None:
    context_path, _ = _write_pass_gate_bundle(tmp_path)

    final, gate = evaluate_and_apply_pass_gate_from_path(
        _pass_result(),
        context_path,
        [],
    )

    assert gate.verdict is Verdict.CONDITIONAL
    assert final.verdict is Verdict.CONDITIONAL


def test_scenario_run_dirs_is_mandatory(tmp_path: Path) -> None:
    context_path, _ = _write_pass_gate_bundle(tmp_path)
    payload = json.loads(context_path.read_text(encoding="utf-8"))
    payload.pop("scenario_run_dirs")
    context_path.write_text(json.dumps(payload), encoding="utf-8")

    with pytest.raises(ValueError, match="scenario_run_dirs"):
        load_pass_gate_context(context_path)


def test_declared_scenario_coverage_cannot_overrule_empty_runs(
    tmp_path: Path,
) -> None:
    context_path, _ = _write_pass_gate_bundle(tmp_path)
    payload = json.loads(context_path.read_text(encoding="utf-8"))
    payload["scenario_coverage"] = _coverage().to_dict()
    context_path.write_text(json.dumps(payload), encoding="utf-8")

    with pytest.raises(ValueError, match="派生"):
        load_pass_gate_context(context_path)


@pytest.mark.parametrize("ref", ["../outside.json", "C:/outside.json"])
def test_evidence_paths_must_stay_inside_root(
    tmp_path: Path, ref: str
) -> None:
    context_path, _ = _write_pass_gate_bundle(tmp_path)
    payload = json.loads(context_path.read_text(encoding="utf-8"))
    payload["evidence"]["environment"] = ref
    context_path.write_text(json.dumps(payload), encoding="utf-8")

    with pytest.raises(ValueError, match="相对路径|evidence_root"):
        load_pass_gate_context(context_path)


def test_same_arbitrary_text_cannot_fill_six_gates(tmp_path: Path) -> None:
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    common = evidence / "common.txt"
    common.write_text("this is not evidence", encoding="utf-8")
    payload = {
        "schema": "firmware-admission.pass-gate-context/2",
        "evidence_root": "evidence",
        "scenario_gate": "P0",
        "scenario_run_dirs": [],
        "evidence": {
            "artifact_manifest": "common.txt",
            "environment": "common.txt",
            "stability": "common.txt",
            "identity": "common.txt",
            "security": "common.txt",
        },
    }
    path = tmp_path / "context.json"
    path.write_text(json.dumps(payload), encoding="utf-8")

    with pytest.raises(ValueError, match="JSON"):
        load_pass_gate_context(path)


def test_arbitrary_environment_raw_text_is_rejected(tmp_path: Path) -> None:
    context_path, evidence = _write_pass_gate_bundle(tmp_path)
    environment_path = evidence / "environment.json"
    environment = json.loads(environment_path.read_text(encoding="utf-8"))
    environment["services"][0]["raw_ref"] = "service.txt"
    environment_path.write_text(json.dumps(environment), encoding="utf-8")
    (evidence / "service.txt").write_text("HTTP 200\n", encoding="utf-8")

    with pytest.raises(ValueError, match="JSON"):
        load_pass_gate_context(context_path)


def test_arbitrary_stability_raw_text_is_rejected(tmp_path: Path) -> None:
    context_path, evidence = _write_pass_gate_bundle(tmp_path)
    (evidence / "run-2.jsonl").write_text("reset appeared stable\n", encoding="utf-8")

    with pytest.raises(ValueError, match="JSONL"):
        load_pass_gate_context(context_path)


def test_arbitrary_security_raw_text_is_rejected(tmp_path: Path) -> None:
    context_path, evidence = _write_pass_gate_bundle(tmp_path)
    security_path = evidence / "security.json"
    security = json.loads(security_path.read_text(encoding="utf-8"))
    security["policy_replay"]["raw_ref"] = "replay.txt"
    security_path.write_text(json.dumps(security), encoding="utf-8")
    (evidence / "replay.txt").write_text("replay ok\n", encoding="utf-8")

    with pytest.raises(ValueError, match="JSON"):
        load_pass_gate_context(context_path)


def test_environment_aggregate_must_match_raw_service_probe(tmp_path: Path) -> None:
    context_path, evidence = _write_pass_gate_bundle(tmp_path)
    service_path = evidence / "service.json"
    service = json.loads(service_path.read_text(encoding="utf-8"))
    service["reachable"] = False
    service_path.write_text(json.dumps(service), encoding="utf-8")

    with pytest.raises(ValueError, match="可达性"):
        load_pass_gate_context(context_path)


def test_security_aggregate_must_match_raw_status(tmp_path: Path) -> None:
    context_path, evidence = _write_pass_gate_bundle(tmp_path)
    replay_path = evidence / "replay.json"
    replay = json.loads(replay_path.read_text(encoding="utf-8"))
    replay["status"] = "failed"
    replay_path.write_text(json.dumps(replay), encoding="utf-8")

    with pytest.raises(ValueError, match="passed"):
        load_pass_gate_context(context_path)


def test_self_asserted_trust_booleans_cannot_bypass_independent_review(
    tmp_path: Path,
) -> None:
    context_path, evidence = _write_pass_gate_bundle(tmp_path)
    contract_dir = evidence / "contract"
    provenance_path = contract_dir / "policy.provenance.json"
    provenance = json.loads(provenance_path.read_text(encoding="utf-8"))
    for key in (
        "verified",
        "trust_anchor_verified",
        "key_usage_digital_signature",
        "signer_binding_verified",
    ):
        provenance["signature"][key] = True
    provenance["device_binding"]["verified"] = True
    provenance["device_binding"]["certificate_chain_verified"] = True
    provenance_path.write_text(json.dumps(provenance), encoding="utf-8")
    _rewrite_manifest(contract_dir)

    with pytest.raises(ValueError, match="独立复核|MUD/CMS"):
        load_pass_gate_context(context_path)


def test_evidence_schema_error_is_rejected(tmp_path: Path) -> None:
    context_path, evidence = _write_pass_gate_bundle(tmp_path)
    stability_path = evidence / "stability.json"
    stability = json.loads(stability_path.read_text(encoding="utf-8"))
    stability["schema"] = "wrong/schema"
    stability_path.write_text(json.dumps(stability), encoding="utf-8")

    with pytest.raises(ValueError, match="schema"):
        load_pass_gate_context(context_path)


def test_evidence_hardlink_is_rejected(tmp_path: Path) -> None:
    context_path, evidence = _write_pass_gate_bundle(tmp_path)
    outside = tmp_path / "outside.json"
    outside.write_text("{}\n", encoding="utf-8")
    target = evidence / "security.json"
    target.unlink()
    try:
        os.link(outside, target)
    except (OSError, NotImplementedError):
        pytest.skip("当前文件系统不能创建硬链接")

    with pytest.raises(ValueError, match="硬链接"):
        load_pass_gate_context(context_path)


def test_evidence_symlink_is_rejected(tmp_path: Path) -> None:
    context_path, evidence = _write_pass_gate_bundle(tmp_path)
    target = evidence / "security.json"
    target.unlink()
    outside = tmp_path / "outside-security.json"
    outside.write_text("{}\n", encoding="utf-8")
    try:
        target.symlink_to(outside)
    except (OSError, NotImplementedError):
        pytest.skip("当前环境不能创建符号链接")

    with pytest.raises(ValueError, match="symlink|junction"):
        load_pass_gate_context(context_path)


def test_empty_receipts_cannot_satisfy_ready_p0_cards() -> None:
    status = build_scenario_coverage_from_run_dirs([], gate="P0")

    assert status.coverage_satisfied is False
    assert status.not_ready_card_ids == ()
    assert status.missing_card_ids == status.required_card_ids


def test_exposure_cli_applies_pass_gate_and_never_keeps_raw_pass(
    tmp_path: Path,
) -> None:
    evidence_path = tmp_path / "evidence.json"
    outcomes_path = tmp_path / "outcomes.json"
    context_path = tmp_path / "context.json"
    output_path = tmp_path / "decision.json"
    evidence_path.write_text(
        json.dumps({"firmware_id": "FW", "evidence": []}), encoding="utf-8"
    )
    checks = load_checks()
    write_outcomes(
        outcomes_path,
        OutcomesDocument(
            firmware_id="FW",
            run_id="run-1",
            generated_at="2026-12-10T12:00:00+08:00",
            checks={
                check.code: ProbeOutcome(
                    check.code,
                    "clear",
                    probe="controlled-negative",
                    command="pytest",
                    raw_ref="tests/test_exposure.py:1",
                    observed="controlled fixture",
                )
                for check in checks
            },
        ),
    )
    context_path, _ = _write_pass_gate_bundle(tmp_path)

    assert (
        exposure_main(
            [
                str(evidence_path),
                "--firmware-id",
                "FW",
                "--outcomes",
                str(outcomes_path),
                "--pass-gate-context",
                str(context_path),
                "--output",
                str(output_path),
            ]
        )
        == 0
    )
    payload = json.loads(output_path.read_text(encoding="utf-8"))
    assert payload["verdict"] == "conditional"
    assert payload["pass_gate"]["verdict"] == "conditional"
