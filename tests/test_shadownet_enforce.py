from __future__ import annotations

import json
from pathlib import Path

import pytest

from src.shadownet import enforce
from src.shadownet.enforce import (
    build_policy_commands,
    evaluate_replay,
    parse_nft_counters,
    plan_with_policy,
    replay_commands,
    rollback_commands,
)
from src.shadownet.planner import build_command_plan, build_logical_plan
from src.shadownet.scenario import load_scenario

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SCENARIOS = PROJECT_ROOT / "configs" / "scenarios"


def _campus():
    return load_scenario(SCENARIOS / "campus.yaml")


def _enterprise():
    return load_scenario(SCENARIOS / "enterprise.yaml")


def _logical(scenario=None, run_id="run-1"):
    return build_logical_plan(scenario or _campus(), run_id)


def test_policy_commands_cover_three_sink_classes():
    commands = {command.id: command for command in build_policy_commands(_logical())}
    assert set(commands) == {
        "nft-input-chain",
        "nft-allow-dns",
        "nft-allow-allowed",
        "nft-allow-ntp",
        "nft-deny-denied",
        "nft-deny-unknown",
    }
    denied = commands["nft-deny-denied"].argv
    assert denied[-1] == '"deny-denied"'
    assert "192.168.0.251/32" in denied
    assert "drop" in denied
    # 校园网默认放行未登记域名 → unknown sink 走 accept
    assert "accept" in commands["nft-deny-unknown"].argv


def test_enterprise_drops_unknown_sink():
    commands = {command.id: command for command in build_policy_commands(_logical(_enterprise()))}
    unknown = commands["nft-deny-unknown"].argv
    assert "drop" in unknown
    assert "accept" not in unknown


def test_policy_commands_go_between_nft_table_and_capture():
    plan = plan_with_policy(build_command_plan(_campus(), "run-1"), _logical())
    ids = [command.id for command in plan.commands]
    assert ids.index("nft-forward-chain") < ids.index("nft-input-chain")
    assert ids.index("nft-deny-unknown") < ids.index("capture")
    assert "mkdir-pcap" in ids


def test_plan_without_nft_chain_rejected():
    plan = build_command_plan(_campus(), "run-1")
    kept = tuple(c for c in plan.commands if c.id != "nft-forward-chain")
    broken = type(plan)(run_id="x", commands=kept, teardown=())
    with pytest.raises(ValueError):
        plan_with_policy(broken, _logical())


def test_parse_nft_counters_by_comment():
    payload = {
        "nftables": [
            {"metainfo": {"version": "1.0.2"}},
            {
                "rule": {
                    "family": "inet",
                    "table": "admission_x",
                    "chain": "input",
                    "expr": [
                        {"counter": {"packets": 7, "bytes": 420}},
                        {"comment": "deny-denied"},
                        {"drop": None},
                    ],
                }
            },
            {
                "rule": {
                    "comment": "allow-allowed",
                    "counter": {"packets": 3, "bytes": 180},
                }
            },
        ]
    }
    counters = parse_nft_counters(json.dumps(payload))
    assert counters["deny-denied"]["packets"] == 7
    assert counters["allow-allowed"]["bytes"] == 180


def test_parse_nft_counters_ignores_rules_without_counter():
    payload = {"nftables": [{"rule": {"expr": [{"comment": "x"}]}}]}
    assert parse_nft_counters(json.dumps(payload)) == {}


def test_evaluate_replay_computes_rates():
    observation = evaluate_replay(
        [
            {"expect": "allow", "blocked": False},
            {"expect": "allow", "blocked": False},
            {"expect": "allow", "blocked": True},
            {"expect": "deny", "blocked": True},
            {"expect": "deny", "blocked": False},
        ]
    )
    payload = observation.to_dict()
    assert payload["allowed_total"] == 3
    assert payload["allowed_blocked"] == 1
    assert payload["false_block_rate"] == pytest.approx(1 / 3)
    assert payload["denied_total"] == 2
    assert payload["denied_passed"] == 1
    assert payload["miss_rate"] == pytest.approx(0.5)


def test_evaluate_replay_empty_is_none():
    payload = evaluate_replay([]).to_dict()
    assert payload["false_block_rate"] is None
    assert payload["miss_rate"] is None


def test_rollback_is_idempotent_command():
    commands = rollback_commands("admission_abc")
    assert len(commands) == 1
    assert commands[0].argv[0] == "sh"
    assert "|| true" in commands[0].argv[-1]


def test_enforce_exports_stable():
    assert enforce.COMMENT_DENY_DENIED == "deny-denied"


def test_replay_commands_prefix_namespace_once():
    """回归：循环变量曾把 netns 前缀覆盖成 "allow"/"deny" 两个字符串。"""
    logical = _logical()
    commands = replay_commands(logical, rounds=1)
    assert commands
    for command in commands:
        assert command.argv[:5] == ("ip", "netns", "exec", logical.namespace, "curl")
        assert command.argv[-1].startswith("http://")
    assert [c.id for c in commands] == [
        "replay-allow-api.vendor.example-r1",
        "replay-deny-telemetry.thirdparty-r1",
    ]


def test_replay_commands_without_namespace():
    logical = build_logical_plan(_campus(), "run-tap", tap="tap2_0")
    commands = replay_commands(logical, rounds=1)
    assert commands[0].argv[0] == "curl"


def test_replay_commands_prefix_namespace_once():
    """回归：循环变量曾把 netns 前缀覆盖成 "allow"/"deny" 两个字符串。"""
    logical = _logical()
    commands = replay_commands(logical, rounds=1)
    assert commands
    for command in commands:
        assert command.argv[:5] == ("ip", "netns", "exec", logical.namespace, "curl")
        assert command.argv[-1].startswith("http://")
    assert [c.id for c in commands] == [
        "replay-allow-api.vendor.example-r1",
        "replay-deny-telemetry.thirdparty-r1",
    ]


def test_replay_commands_without_namespace():
    logical = build_logical_plan(_campus(), "run-tap", tap="tap2_0")
    commands = replay_commands(logical, rounds=1)
    assert commands[0].argv[0] == "curl"
