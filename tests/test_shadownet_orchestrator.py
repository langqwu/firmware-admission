from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from src.shadownet.cli import main
from src.shadownet.executor import DryRunRunner, ProcessHandle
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


def test_ai_review_can_only_remove_rejected_e3(tmp_path):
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

    assert summary["evidence"] == 0
    assert summary["decision_basis"] == "static+runtime+ai-review"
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
