from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

import pytest

from src.config import load_yaml
from src.shadownet.planner import build_logical_plan
from src.shadownet.scenario import load_scenario, validate_scenario
from src.shadownet.topology import main as topology_main

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SCENARIO = PROJECT_ROOT / "configs" / "scenarios" / "enterprise.yaml"


def _scenario():
    return load_scenario(SCENARIO)


def _data() -> dict:
    return load_yaml(SCENARIO)


def test_topology_plan_entry_reuses_planner(tmp_path):
    out_root = tmp_path / "topology"
    assert (
        topology_main(
            [
                "plan",
                "--scenario",
                str(SCENARIO),
                "--run-id",
                "s04-plan",
                "--out-root",
                str(out_root),
            ]
        )
        == 0
    )
    payload = json.loads(
        (out_root / "s04-plan" / "plan.json").read_text(encoding="utf-8")
    )
    assert payload["metadata"]["topology"] == "routed_vlan"
    assert payload["metadata"]["routed_topology"]["vlan_id"] == 100
    assert any(item["id"] == "forward-counters" for item in payload["commands"])


def test_routed_plan_is_deterministic():
    first = build_logical_plan(
        _scenario(), "s04-routed", topology="routed_vlan"
    ).to_dict()
    second = build_logical_plan(
        _scenario(), "s04-routed", topology="routed_vlan"
    ).to_dict()
    assert first == second
    assert first["topology"] == "routed_vlan"
    assert first["routed_topology"]["update_ip"] == "10.99.0.10"
    assert first["routed_topology"]["denied_cloud_ip"] == "10.99.0.20"
    assert first["routed_topology"]["management_ip"] == "10.10.10.10"


def _overlap(data):
    data["segments"][2]["cidr"] = "10.99.99.64/26"
    data["segments"][2]["gateway"] = "10.99.99.65"


def _gateway_duplicate(data):
    data["segments"][2]["gateway"] = data["segments"][1]["gateway"]


def _gateway_on_network(data):
    data["segments"][0]["gateway"] = "192.168.0.0"


def _listener_on_gateway(data):
    data["services"][1]["listen"] = "10.10.10.1"


def _listener_on_broadcast(data):
    data["services"][1]["listen"] = "192.168.0.255"


def _duplicate_listener(data):
    data["services"][1]["listen"] = data["services"][0]["listen"]
    data["services"][1]["port"] = data["services"][0]["port"]
    data["services"][1]["proto"] = data["services"][0]["proto"]


@pytest.mark.parametrize(
    ("mutator", "message"),
    [
        (_overlap, "重叠"),
        (_gateway_duplicate, "gateway"),
        (_gateway_on_network, "gateway"),
        (_listener_on_gateway, "网关"),
        (_listener_on_broadcast, "广播"),
        (_duplicate_listener, "listen/port/proto"),
    ],
)
def test_invalid_topology_inputs_are_rejected(mutator, message):
    data = _data()
    mutator(data)
    with pytest.raises(ValueError, match=message):
        validate_scenario(data, source="enterprise")


def test_missing_management_role_is_rejected_by_routed_planner():
    scenario = _scenario()
    scenario = replace(
        scenario,
        segments=tuple(
            item for item in scenario.segments if item.role != "management"
        ),
    )
    with pytest.raises(ValueError, match="management"):
        build_logical_plan(scenario, "s04-routed", topology="routed_vlan")


def test_missing_firmware_attachment_is_rejected():
    data = _data()
    data["segments"][0]["attach"] = "none"
    with pytest.raises(ValueError, match="attach=firmware"):
        validate_scenario(data, source="enterprise")


def test_duplicate_segment_id_is_rejected():
    data = _data()
    data["segments"][1]["id"] = "iot"
    with pytest.raises(ValueError, match="重复"):
        validate_scenario(data, source="enterprise")


def test_invalid_route_segment_reference_is_rejected():
    data = _data()
    data["ingress"]["rules"][0]["dst"] = "missing-zone"
    with pytest.raises(ValueError, match="不在 segments"):
        validate_scenario(data, source="enterprise")
