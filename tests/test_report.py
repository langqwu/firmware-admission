"""src.report 的判定报告、Markdown/JSON 与 CLI 测试。"""

from __future__ import annotations

import hashlib
import json
import shutil
from pathlib import Path

import pytest

from src.exposure import ExposureResult
from src.pass_gate import (
    EnvironmentFidelity,
    EvidenceCoordinate,
    GateResult,
    GateStatus,
    PassGateResult,
)
from src.report import (
    build_report,
    decision_from_exposure,
    main,
    render_json,
    render_markdown,
)
from src.schema import (
    Evidence,
    EvidenceLevel,
    Firmware,
    Granularity,
    Policy,
    RuleFormat,
    Verdict,
)

CONTRACT_FIXTURE = (
    Path(__file__).resolve().parents[1]
    / "materials"
    / "contracts"
    / "dcs-runtime"
)


def _firmware() -> Firmware:
    return Firmware(
        id="A3",
        vendor="Tenda",
        model="AC15",
        version="V15.03.05.18",
        sha256="TODO(measure)",
        source_url="https://example.invalid/ac15.zip",
    )


def _evidence(check_code: str, level: EvidenceLevel = EvidenceLevel.E3) -> Evidence:
    return Evidence(
        id=f"E-A3-{check_code}",
        firmware_id="A3",
        check_code=check_code,
        level=level,
        confidence=0.5,
        raw_ref="webroot_ro/config.cfg:1",
        detail="静态发现，待实测",
    )


def _result() -> ExposureResult:
    return ExposureResult(
        exposure=0.642,
        assurance=0.262,
        verdict=Verdict.CONDITIONAL,
        confidence=0.5,
        reasons=["证据不足：assurance=0.262 < 0.60"],
        per_check={"CRED_DEFAULT_ADMIN_WEB": {"status": "found"}},
    )


def _write_pass_gate_bundle(tmp_path: Path) -> Path:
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
                "environment_fidelity": "firmae",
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
    for run_id in ("run-1", "run-2", "run-3"):
        (evidence / f"{run_id}.jsonl").write_text(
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
    shutil.copytree(CONTRACT_FIXTURE, evidence / "contract")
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
    context_path = tmp_path / "pass-gate.json"
    context_path.write_text(
        json.dumps(
            {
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
        ),
        encoding="utf-8",
    )
    return context_path


def test_decision_from_exposure_carries_fields() -> None:
    evidence = [_evidence("CRED_DEFAULT_ADMIN_WEB")]
    decision = decision_from_exposure("A3", evidence, _result())

    assert decision.firmware_id == "A3"
    assert decision.verdict is Verdict.CONDITIONAL
    assert decision.confidence == 0.5
    assert decision.exposure == 0.642
    assert decision.evidence_ids == ["E-A3-CRED_DEFAULT_ADMIN_WEB"]


def test_build_report_static_only_and_counts() -> None:
    evidence = [
        _evidence("CRED_DEFAULT_ADMIN_WEB"),
        _evidence("UNAUTH_MGMT_ENDPOINT"),
        _evidence("EGRESS_FIXED_CLOUD_ENDPOINT"),
    ]
    decision = decision_from_exposure("A3", evidence, _result())
    report = build_report(
        _firmware(), decision, evidence, exposure_result=_result()
    )

    assert report["firmware"]["model"] == "AC15"
    assert report["decision"]["verdict"] == "conditional"
    assert report["evidence"]["total"] == 3
    assert report["evidence"]["by_level"]["E3"] == 3
    assert report["evidence"]["by_category"]["CRED"] == 1
    assert report["evidence"]["by_category"]["UNAUTH"] == 1
    assert report["evidence"]["by_category"]["EGRESS"] == 1
    assert report["static_only"] is True
    assert "E3" in report["disclaimer"]
    assert report["assurance"] == 0.262


def test_build_report_with_policy() -> None:
    policy = Policy(
        firmware_id="A3",
        granularity=Granularity.FQDN,
        rule_format=RuleFormat.ACL,
        rules=["permit tcp any host www.tenda.com.cn eq 443"],
        asn_fallback=False,
        rollback_ref="rb-A3",
    )
    evidence = [_evidence("EGRESS_FIXED_CLOUD_ENDPOINT")]
    report = build_report(_firmware(), decision_from_exposure("A3", evidence, _result()), evidence, policy)

    assert report["policy"]["granularity"] == "fqdn"
    assert report["policy"]["rule_count"] == 1
    assert report["policy"]["rollback_ref"] == "rb-A3"


def test_render_markdown_contains_sections() -> None:
    evidence = [_evidence("CRED_DEFAULT_ADMIN_WEB")]
    report = build_report(_firmware(), decision_from_exposure("A3", evidence, _result()), evidence)
    markdown = render_markdown(report)

    assert "# 入网体检报告：A3" in markdown
    assert "## 1. 结论" in markdown
    assert "## 2. 证据清单" in markdown
    assert "webroot_ro/config.cfg:1" in markdown
    assert "E3" in markdown
    assert "TODO(measure)" in markdown
    assert "本样例未生成策略" in markdown


def test_render_json_roundtrip() -> None:
    evidence = [_evidence("CRED_DEFAULT_ADMIN_WEB")]
    report = build_report(_firmware(), decision_from_exposure("A3", evidence, _result()), evidence)

    assert json.loads(render_json(report)) == report


def test_report_contains_pass_gate_and_downgrades_raw_pass() -> None:
    raw_exposure = ExposureResult(
        exposure=0.0,
        assurance=1.0,
        verdict=Verdict.PASS,
        confidence=1.0,
        reasons=["旧规则放行"],
        per_check={},
    )
    pass_gate = PassGateResult(
        coordinate=EvidenceCoordinate(
            evidence_level=EvidenceLevel.E1,
            environment_fidelity=EnvironmentFidelity.FIRMAE,
            scenario_coverage=0.0,
        ),
        gates=(
            GateResult(
                "scenario_coverage",
                GateStatus.CONDITIONAL,
                ("缺少 P0 场景回执",),
            ),
        ),
        verdict=Verdict.CONDITIONAL,
        reasons=("scenario_coverage: 缺少 P0 场景回执",),
    )
    exposure = ExposureResult(
        exposure=raw_exposure.exposure,
        assurance=raw_exposure.assurance,
        verdict=Verdict.CONDITIONAL,
        confidence=raw_exposure.confidence,
        reasons=[*raw_exposure.reasons, *pass_gate.reasons],
        per_check=raw_exposure.per_check,
    )
    decision = decision_from_exposure("A3", [], exposure)
    report = build_report(
        _firmware(),
        decision,
        [],
        exposure_result=exposure,
        pass_gate_result=pass_gate,
    )
    markdown = render_markdown(report)

    assert decision.verdict is Verdict.CONDITIONAL
    assert report["pass_gate"]["verdict"] == "conditional"
    assert report["pass_gate"]["coordinate"]["scenario_coverage"] == 0.0
    assert "## Pass v2 六门槛" in markdown
    assert "scenario_coverage" in markdown


def test_forged_six_gate_pass_cannot_enter_decision() -> None:
    exposure = ExposureResult(
        exposure=0.0,
        assurance=1.0,
        verdict=Verdict.PASS,
        confidence=1.0,
        reasons=[],
        per_check={},
    )
    forged = PassGateResult(
        coordinate=EvidenceCoordinate(
            evidence_level=None,
            environment_fidelity=EnvironmentFidelity.FIRMAE,
            scenario_coverage=1.0,
        ),
        gates=tuple(
            GateResult(gate_id, GateStatus.PASS, ("forged",))
            for gate_id in (
                "artifact_integrity",
                "environment_fidelity",
                "scenario_coverage",
                "behavior_stability",
                "identity_policy_source",
                "deterministic_security_rollback",
            )
        ),
        verdict=Verdict.PASS,
        reasons=(),
    )

    with pytest.raises(TypeError):
        decision_from_exposure("A3", [], exposure, forged)


def test_main_writes_markdown_with_policy(tmp_path: Path) -> None:
    evidence_path = tmp_path / "evidence.json"
    output = tmp_path / "report.md"
    payload = {
        "firmware_id": "A3",
        "evidence": [
            {
                "id": "E-A3-1",
                "firmware_id": "A3",
                "check_code": "EGRESS_FIXED_CLOUD_ENDPOINT",
                "level": "E3",
                "confidence": 0.4,
                "raw_ref": "webroot_ro/default.cfg:86",
                "detail": "静态发现硬编码 https 外联地址 host=www.tenda.com.cn；待实测",
            }
        ],
    }
    evidence_path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")

    assert (
        main(
            [
                "--evidence",
                str(evidence_path),
                "--firmware-id",
                "A3",
                "--vendor",
                "Tenda",
                "--model",
                "AC15",
                "--version",
                "V15.03.05.18",
                "--output",
                str(output),
                "--with-policy",
            ]
        )
        == 0
    )
    text = output.read_text(encoding="utf-8")
    assert "# 入网体检报告：A3" in text
    assert "conditional" in text
    assert "permit tcp any host www.tenda.com.cn eq 443" in text


def test_main_renders_all_six_pass_gate_rows(tmp_path: Path) -> None:
    evidence_path = tmp_path / "evidence.json"
    output = tmp_path / "report.md"
    evidence_path.write_text(
        json.dumps({"firmware_id": "A3", "evidence": []}),
        encoding="utf-8",
    )
    context_path = _write_pass_gate_bundle(tmp_path)

    assert (
        main(
            [
                "--evidence",
                str(evidence_path),
                "--firmware-id",
                "A3",
                "--pass-gate-context",
                str(context_path),
                "--output",
                str(output),
            ]
        )
        == 0
    )
    text = output.read_text(encoding="utf-8")
    assert "## Pass v2 六门槛" in text
    assert "| 判定 | **conditional** |" in text
    for gate_id in (
        "artifact_integrity",
        "environment_fidelity",
        "scenario_coverage",
        "behavior_stability",
        "identity_policy_source",
        "deterministic_security_rollback",
    ):
        assert f"| {gate_id} |" in text
