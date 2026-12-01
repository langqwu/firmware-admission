"""SN-10 集成测试：真实 Linux root 下跑通 stub 全链路。

Windows 上自动跳过（没有 netns/nft），不影响 `pytest -q` 全绿；
在 WSL 里用 `sudo python3 -m pytest tests/test_shadownet_integration.py -q` 单独跑。
"""

from __future__ import annotations

import os
import platform
import subprocess
from pathlib import Path

import pytest

from src.shadownet.orchestrator import RunOptions, run

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SCENARIO = PROJECT_ROOT / "configs" / "scenarios" / "campus.yaml"

_IS_ROOT_LINUX = platform.system() == "Linux" and hasattr(os, "geteuid") and os.geteuid() == 0

pytestmark = pytest.mark.skipif(not _IS_ROOT_LINUX, reason="需要 Linux root（netns/nft）")


def _ip(*args: str) -> str:
    return subprocess.run(["ip", *args], capture_output=True, text=True, timeout=20).stdout


def test_stub_end_to_end_leaves_no_residue(tmp_path):
    options = RunOptions(
        scenario_path=SCENARIO,
        run_id="it-stub",
        mode="netns",
        capture_s=3,
        replay_rounds=1,
        out_root=tmp_path / "runs",
        pcap_root=tmp_path / "pcap",
    )
    summary = run(options)
    assert summary["executed"] is True
    assert summary["ok"] is True, summary.get("error")
    out = tmp_path / "runs" / "it-stub"
    for name in ("run.json", "verify.json", "decision.json", "flows_summary.json"):
        assert (out / name).is_file(), name
    assert _ip("netns", "list").count("admission-") == 0
    table = subprocess.run(
        ["nft", "list", "tables"], capture_output=True, text=True, timeout=20
    ).stdout
    assert "admission_" not in table


def test_replay_reports_rates(tmp_path):
    options = RunOptions(
        scenario_path=SCENARIO,
        run_id="it-replay",
        mode="netns",
        capture_s=2,
        replay_rounds=2,
        out_root=tmp_path / "runs",
        pcap_root=tmp_path / "pcap",
    )
    summary = run(options)
    replay = summary.get("replay", {})
    assert replay.get("allowed_total", 0) >= 2
    assert replay.get("false_block_rate") == 0.0
    assert replay.get("miss_rate") == 0.0
