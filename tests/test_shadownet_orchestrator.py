from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from src.shadownet.cli import main
from src.shadownet.executor import DryRunRunner, ProcessHandle
from src.shadownet.model import CommandResult
from src.shadownet.orchestrator import (
    RunOptions,
    firmware_from_anchors,
    run,
    summarize_run,
)

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SCENARIO = PROJECT_ROOT / "configs" / "scenarios" / "campus.yaml"


def _options(tmp_path: Path, **overrides) -> RunOptions:
    base = dict(
        scenario_path=SCENARIO,
        run_id="t1",
        mode="dry-run",
        capture_s=0,
        out_root=tmp_path / "runs",
        pcap_root=tmp_path / "pcap",
    )
    base.update(overrides)
    return RunOptions(**base)


def test_dry_run_writes_plan_and_marks_ineligible(tmp_path):
    summary = run(_options(tmp_path))
    assert summary["ok"] is True
    assert summary["evidence_eligible"] is False
    assert summary.get("artifacts", {}) == {}
    out = tmp_path / "runs" / "t1"
    assert (out / "commands.txt").exists()
    assert json.loads((out / "run.json").read_text(encoding="utf-8"))["evidence_eligible"] is False
    assert "nft-input-chain" in (out / "commands.txt").read_text(encoding="utf-8")
    assert b"\r" not in (out / "commands.txt").read_bytes()


def test_dry_run_records_single_fault_profile_without_device_evidence(tmp_path):
    summary = run(
        _options(
            tmp_path,
            topology="routed_vlan",
            fault_profile="dns-nxdomain:update.vendor.example",
        )
    )
    assert summary["ok"] is True
    assert summary["evidence_eligible"] is False
    assert summary["fault_profile"]["kind"] == "dns-nxdomain"
    assert summary["verify"]["status"] == "NOT_RUN"
    assert summary["verify"]["evidence_eligible"] is False
    out = tmp_path / "runs" / "t1"
    plan = json.loads((out / "plan.json").read_text(encoding="utf-8"))
    contract = json.loads((out / "contract.json").read_text(encoding="utf-8"))
    assert plan["metadata"]["fault_profile"]["hostname"] == "update.vendor.example"
    assert contract["fault_profile"]["kind"] == "dns-nxdomain"
    commands = (out / "commands.txt").read_text(encoding="utf-8")
    assert "dns-fault" in commands and "dnsmasq" not in commands


def test_dry_run_records_service_fault_without_device_evidence(tmp_path):
    summary = run(
        _options(
            tmp_path,
            topology="routed_vlan",
            service_fault="https-status:503",
        )
    )
    assert summary["ok"] is True
    assert summary["evidence_eligible"] is False
    assert summary["service_fault"]["kind"] == "https-status"
    assert summary["verify"]["status"] == "NOT_RUN"
    out = tmp_path / "runs" / "t1"
    plan = json.loads((out / "plan.json").read_text(encoding="utf-8"))
    contract = json.loads((out / "contract.json").read_text(encoding="utf-8"))
    assert plan["metadata"]["service_fault"]["status"] == 503
    assert contract["service_fault"]["kind"] == "https-status"
    commands = (out / "commands.txt").read_text(encoding="utf-8")
    assert "service-fault-check" in commands
    assert "--status 503" in commands


def test_dry_run_with_tap_does_not_claim_device_evidence(tmp_path):
    summary = run(
        _options(
            tmp_path,
            topology="routed_vlan",
            tap="tap2_0",
            service_fault="https-status:503",
        )
    )
    assert summary["ok"] is True
    assert summary["executed"] is False
    assert summary["evidence_eligible"] is False
    assert summary["decision_basis"] == "none"
    assert summary["verify"]["status"] == "NOT_RUN"


def test_netns_mode_writes_full_artifact_set(tmp_path):
    summary = run(_options(tmp_path, mode="netns"), runner=DryRunRunner())
    assert summary["ok"] is True
    # stub 里没有真设备，流量全是我们自己的探测 → 不算设备证据
    assert summary["executed"] is True
    assert summary["evidence_eligible"] is False
    assert summary["decision_basis"] == "stub-self-test"
    out = tmp_path / "runs" / "t1"
    for name in ("plan.json", "commands.txt", "run.json", "flows.jsonl", "evidence.json",
                 "decision.json", "policy.json", "verify.json", "contract.json"):
        assert (out / name).exists(), name
    assert summary["flows"] == 0
    assert summary["decision"]["verdict"] in {"pass", "conditional", "reject"}
    contract = json.loads((out / "contract.json").read_text(encoding="utf-8"))
    assert contract["schema"] == "shadownet.contract/1"
    assert contract["evidence_eligible"] is False


def test_netns_mode_with_firmware_writes_report(tmp_path):
    summary = run(
        _options(tmp_path, mode="netns", firmware_id="A2"), runner=DryRunRunner()
    )
    assert summary["firmware"] == "A2"
    assert (tmp_path / "runs" / "t1" / "report.md").exists()


def test_invalid_mode_rejected(tmp_path):
    with pytest.raises(ValueError):
        _options(tmp_path, mode="cloud")


def test_invalid_topology_is_rejected_and_routed_tap_is_supported(tmp_path):
    with pytest.raises(ValueError, match="topology"):
        _options(tmp_path, topology="magic")
    options = _options(tmp_path, topology="routed_vlan", tap="tap2_0")
    assert options.tap == "tap2_0"


def test_firmware_from_anchors_does_not_invent_sha():
    firmware = firmware_from_anchors("A2")
    assert firmware is not None
    assert firmware.vendor == "D-Link"
    assert firmware.sha256 == ""
    assert firmware_from_anchors("NOPE") is None


def test_summarize_run_contains_verdict(tmp_path):
    summary = run(_options(tmp_path, mode="netns"), runner=DryRunRunner())
    text = "\n".join(summarize_run(summary))
    assert "evidence_eligible=False" in text
    assert "verdict=" in text


def test_cli_dry_run_exit_zero(tmp_path, capsys):
    code = main(
        [
            "run",
            "--scenario", str(SCENARIO),
            "--run-id", "cli-1",
            "--mode", "dry-run",
            "--out-root", str(tmp_path / "runs"),
            "--pcap-root", str(tmp_path / "pcap"),
        ]
    )
    assert code == 0
    assert "evidence_eligible=False" in capsys.readouterr().out


def test_cli_missing_scenario_exit_two(tmp_path):
    assert main(["run", "--scenario", str(tmp_path / "nope.yaml"), "--run-id", "x"]) == 2


def test_cli_routed_dry_run_reuses_planner(tmp_path, capsys):
    code = main(
        [
            "run",
            "--scenario",
            str(PROJECT_ROOT / "configs" / "scenarios" / "enterprise.yaml"),
            "--run-id",
            "cli-routed",
            "--mode",
            "dry-run",
            "--topology",
            "routed_vlan",
            "--out-root",
            str(tmp_path / "runs"),
            "--pcap-root",
            str(tmp_path / "pcap"),
        ]
    )
    assert code == 0
    output = capsys.readouterr().out
    assert "evidence_eligible=False" in output
    plan = json.loads(
        (tmp_path / "runs" / "cli-routed" / "plan.json").read_text(encoding="utf-8")
    )
    assert plan["metadata"]["topology"] == "routed_vlan"
    assert "probe-forward-allow-update" in {
        item["id"] for item in plan["commands"]
    }


def test_tap_mode_counts_as_device_tap(tmp_path):
    summary = run(
        _options(tmp_path, mode="netns", tap="tap2_0", firmware_id="A2"),
        runner=DryRunRunner(),
    )
    assert summary["evidence_eligible"] is True
    assert summary["decision_basis"] == "device-tap"


def test_static_evidence_is_merged_with_runtime(tmp_path):
    static = tmp_path / "static.json"
    static.write_text(
        json.dumps(
            [
                {
                    "id": "E-ST-A2-E3-001",
                    "firmware_id": "A2",
                    "check_code": "CRED_HARDCODED_SECRET",
                    "level": "E3",
                    "confidence": 0.3,
                    "raw_ref": "static.json#1",
                    "detail": "静态导出",
                }
            ]
        ),
        encoding="utf-8",
    )
    summary = run(
        _options(tmp_path, mode="netns", tap="tap2_0", static_evidence=static),
        runner=DryRunRunner(),
    )
    assert summary["evidence_stats"]["static"] == 1
    assert summary["decision_basis"] == "static+runtime"


def _write_ai_review_fixture(tmp_path):
    static = tmp_path / "static.json"
    static.write_text(
        json.dumps(
            [
                {
                    "id": "E-ST-E3-001",
                    "firmware_id": "A2",
                    "check_code": "UNAUTH_MGMT_ENDPOINT",
                    "level": "E3",
                    "confidence": 0.3,
                    "raw_ref": "static.json#1",
                    "detail": "帮助页链接",
                }
            ]
        ),
        encoding="utf-8",
    )
    reviews = tmp_path / "ai-reviews.json"
    reviews.write_text(
        json.dumps(
            [
                {
                    "evidence_id": "E-ST-E3-001",
                    "decision": "reject",
                    "grounded_quote": "帮助页链接",
                    "reason": "不是管理接口",
                    "confidence": 0.9,
                    "accepted": True,
                    "model": "deepseek-v4.1-flash-1017",
                    "prompt_version": "evidence-audit-v1",
                    "latency_ms": 10,
                    "usage": {"total_tokens": 1},
                    "request_id": "req-1",
                    "input_sha256": "abc",
                    "error": "",
                }
            ],
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )
    return static, reviews


def test_ai_review_defaults_to_suggestion_only(tmp_path):
    static, reviews = _write_ai_review_fixture(tmp_path)
    summary = run(
        _options(
            tmp_path,
            mode="netns",
            tap="tap2_0",
            static_evidence=static,
            ai_reviews_path=reviews,
        ),
        runner=DryRunRunner(),
    )

    assert summary["evidence"] == 1
    assert summary["evidence_stats"]["suggested_by_ai"] == 1
    assert summary["evidence_stats"]["approved_by_human"] == 0
    assert summary["evidence_stats"]["removed_after_human_approval"] == 0
    assert summary["decision_basis"] == "static+runtime+ai-advisory"
    artifact = json.loads(
        (tmp_path / "runs" / "t1" / "ai_review.json").read_text(encoding="utf-8")
    )
    assert artifact["suggested_evidence_ids"] == ["E-ST-E3-001"]
    assert artifact["removed_evidence_ids"] == []


def test_ai_review_removes_only_human_approved_e3(tmp_path):
    static, reviews = _write_ai_review_fixture(tmp_path)
    approvals = tmp_path / "ai-approvals.json"
    approvals.write_text(
        json.dumps({"approved_evidence_ids": ["E-ST-E3-001"]}),
        encoding="utf-8",
    )

    summary = run(
        _options(
            tmp_path,
            mode="netns",
            tap="tap2_0",
            static_evidence=static,
            ai_reviews_path=reviews,
            ai_approvals_path=approvals,
        ),
        runner=DryRunRunner(),
    )

    assert summary["evidence"] == 0
    assert summary["evidence_stats"]["approved_by_human"] == 1
    assert summary["evidence_stats"]["removed_after_human_approval"] == 1
    assert summary["decision_basis"] == "static+runtime+ai-advisory+human-approved"
    assert (
        tmp_path / "runs" / "t1" / "ai_review.json"
    ).is_file()


class _FailingRunner:
    def run(self, command):
        return SimpleNamespace(id=command.id, returncode=1, stdout="", stderr="boom")

    def spawn(self, command):
        stop = lambda: SimpleNamespace(
            id=command.id, argv=command.argv, returncode=0, stdout="", stderr=""
        )
        return SimpleNamespace(id=command.id, argv=command.argv, stop=stop)


def test_failed_run_is_degraded_and_still_writes_decision(tmp_path):
    summary = run(_options(tmp_path, mode="netns"), runner=_FailingRunner())
    assert summary["schema"] == "shadownet.run/2"
    assert summary["ok"] is False
    assert summary["degraded"] is True
    assert summary["evidence_eligible"] is False
    assert summary["replay"] == {"skipped": True, "reason": "前置步骤失败，未回放"}
    assert "decision" in summary
    out = tmp_path / "runs" / "t1"
    assert (out / "decision.json").exists()
    contract = json.loads((out / "contract.json").read_text(encoding="utf-8"))
    assert contract["degraded"] is True
    assert contract["evidence_eligible"] is False


def test_failed_device_tap_run_is_not_evidence_eligible(tmp_path):
    summary = run(
        _options(tmp_path, mode="netns", tap="tap2_0"),
        runner=_FailingRunner(),
    )
    assert summary["degraded"] is True
    assert summary["evidence_eligible"] is False
    assert summary["decision_basis"] == "device-tap"


class _DeadProcess:
    returncode = 7

    def poll(self):
        return 7


class _DeadSinkRunner:
    """后台假服务一启动就退出（典型是端口被旧进程占用）。"""

    def run(self, command):
        return SimpleNamespace(id=command.id, returncode=0, stdout="", stderr="")

    def spawn(self, command):
        return ProcessHandle(id=command.id, argv=command.argv, process=_DeadProcess())


def test_dead_background_service_fails_readiness_gate(tmp_path):
    summary = run(_options(tmp_path, mode="netns"), runner=_DeadSinkRunner())
    assert summary["ok"] is False
    assert summary["degraded"] is True
    assert "后台进程已退出" in summary["error"]
    assert summary["evidence_eligible"] is False
    assert summary["replay"] == {"skipped": True, "reason": "前置步骤失败，未回放"}


def test_stub_mode_rejects_address_conflict(tmp_path, monkeypatch):
    """FirmAE 的 tap 占着 192.168.0.2 时，stub 必须直接报错而不是静默错绑。"""
    from src.shadownet import orchestrator

    monkeypatch.setattr(
        orchestrator, "_stub_address_conflict", lambda logical: "192.168.0.2 已被 tap2_0 占用"
    )
    with pytest.raises(ValueError, match="地址冲突"):
        run(_options(tmp_path, mode="netns"), runner=DryRunRunner())


class _RoutedRunner:
    def __init__(self, *, counters_ok: bool = True) -> None:
        self.counters_ok = counters_ok

    def run(self, command):
        stdout = ""
        returncode = 0
        if command.id == "probe-forward-deny-cloud":
            stdout = "blocked\n"
        elif command.id == "td-residual-check":
            stdout = "residual=0\n"
        elif command.id == "forward-counters":
            if not self.counters_ok:
                return CommandResult(id=command.id, argv=command.argv, returncode=0)
            stdout = json.dumps(
                {
                    "nftables": [
                        {
                            "rule": {
                                "expr": [
                                    {"counter": {"packets": 1, "bytes": 60}},
                                    {"comment": name},
                                ]
                            }
                        }
                        for name in (
                            "allow-update",
                            "deny-cloud",
                            "deny-management",
                            "allow-east-west",
                        )
                    ]
                }
            )
        return CommandResult(
            id=command.id,
            argv=command.argv,
            returncode=returncode,
            stdout=stdout,
        )

    def spawn(self, command):
        return ProcessHandle(id=command.id, argv=command.argv)


def test_routed_netns_verifies_forward_paths_and_teardown(tmp_path):
    summary = run(
        _options(
            tmp_path,
            mode="netns",
            topology="routed_vlan",
            scenario_path=PROJECT_ROOT / "configs" / "scenarios" / "enterprise.yaml",
        ),
        runner=_RoutedRunner(),
    )
    assert summary["ok"] is True
    assert summary["topology"] == "routed_vlan"
    assert summary["network_policy_verified"] is True
    assert summary["evidence_eligible"] is False
    assert summary["verify"]["status"] == "PASS"
    assert all(summary["verify"]["checks"].values())
    verify = json.loads(
        (tmp_path / "runs" / "t1" / "verify.json").read_text(encoding="utf-8")
    )
    assert verify["checks"]["residual_zero"] is True
    assert verify["teardown_results"][-1]["id"] == "td-residual-check"
    verification = json.loads(
        (
            tmp_path / "runs" / "t1" / "verification.jsonl"
        ).read_text(encoding="utf-8").strip()
    )
    assert verification["event"] == "shadownet.verify"
    assert verification["network_policy_verified"] is True


def test_routed_missing_forward_counter_fails_overall_run(tmp_path):
    summary = run(
        _options(
            tmp_path,
            mode="netns",
            topology="routed_vlan",
            scenario_path=PROJECT_ROOT / "configs" / "scenarios" / "enterprise.yaml",
        ),
        runner=_RoutedRunner(counters_ok=False),
    )
    assert summary["ok"] is False
    assert summary["degraded"] is True
    assert summary["network_policy_verified"] is False
    assert summary["verify"]["status"] == "FAIL"
