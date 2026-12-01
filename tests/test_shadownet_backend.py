from __future__ import annotations

import json

from src.shadownet.backend import DryRunBackend
from src.shadownet.model import CommandPlan, PlannedCommand


def _plan():
    return CommandPlan(
        run_id="dry-1",
        commands=(
            PlannedCommand(id="setup", argv=("ip", "netns", "add", "admission")),
        ),
        teardown=(
            PlannedCommand(id="del-ns", argv=("ip", "netns", "del", "admission")),
        ),
    )


def test_dry_run_writes_plan_commands_and_run(tmp_path):
    result = DryRunBackend(tmp_path).run(_plan())
    assert result.ok is True
    assert (tmp_path / "plan.json").exists()
    assert (tmp_path / "commands.txt").exists()
    assert (tmp_path / "run.json").exists()
    payload = json.loads((tmp_path / "run.json").read_text(encoding="utf-8"))
    assert payload["mode"] == "dry-run"
    assert payload["evidence_eligible"] is False
    assert payload["result"]["ok"] is True


def test_dry_run_commands_txt_contains_setup_and_teardown(tmp_path):
    DryRunBackend(tmp_path).run(_plan())
    text = (tmp_path / "commands.txt").read_text(encoding="utf-8")
    assert "ip netns add admission" in text
    assert "# teardown" in text
    assert "ip netns del admission" in text
