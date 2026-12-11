from __future__ import annotations

import json
from pathlib import Path

import pytest

from src.shadownet.faults import (
    build_wan_recovery_commands,
    run_control_plane_smoke,
    run_eastwest_control_plane_smoke,
    run_onboarding_control_plane_smoke,
    run_service_control_plane_smoke,
    verify_control_plane_smoke,
    verify_eastwest_control_plane_smoke,
    verify_onboarding_control_plane_smoke,
    verify_service_control_plane_smoke,
)
from src.shadownet.planner import build_logical_plan
from src.shadownet.scenario import load_scenario


def test_p1_fault_control_smoke_covers_dns_and_ntp(tmp_path: Path) -> None:
    out = tmp_path / "p1-fault-smoke"
    payload = run_control_plane_smoke(out, timeout_s=0.2)

    assert payload["status"] == "PASS"
    assert payload["evidence_class"] == "control-plane-self-test"
    assert payload["device_evidence"] is False
    assert payload["summary"] == {"total": 9, "pass": 9, "fail": 0}
    assert {item["id"] for item in payload["cases"]} == {
        "dns-normal-a",
        "dns-nxdomain",
        "dns-timeout",
        "dns-wrong-a",
        "dns-rebind-first",
        "dns-rebind-second",
        "ntp-sync",
        "ntp-clock-forward",
        "ntp-timeout",
    }
    assert (out / "dns-fault.log").is_file()
    assert (out / "ntp-fault.log").is_file()
    assert (out / "events.jsonl").is_file()
    assert len((out / "manifest.sha256").read_text(encoding="utf-8").splitlines()) == 5
    summary = json.loads((out / "summary.json").read_text(encoding="utf-8"))
    assert summary["status"] == "PASS"
    assert verify_control_plane_smoke(out)

    (out / "summary.md").write_text("tampered\n", encoding="utf-8")
    assert not verify_control_plane_smoke(out)


def test_wan_recovery_command_plan_binds_router_interface() -> None:
    scenario = load_scenario("configs/scenarios/enterprise.yaml")
    logical = build_logical_plan(
        scenario,
        "p1-wan-recovery",
        topology="routed_vlan",
    )
    commands = build_wan_recovery_commands(logical, disconnected_s=60)

    assert [item.id for item in commands] == [
        "fault-wan-down",
        "fault-wan-disconnected",
        "fault-wan-up",
    ]
    assert commands[0].argv[-1] == "down"
    assert commands[1].argv == ("sleep", "60")
    assert commands[2].argv[-1] == "up"
    assert commands[0].namespace == logical.routed_topology.router_namespace
    assert commands[2].namespace == logical.routed_topology.router_namespace
    with pytest.raises(ValueError, match="1..3600"):
        build_wan_recovery_commands(logical, disconnected_s=0)


def test_wan_recovery_requires_routed_topology() -> None:
    scenario = load_scenario("configs/scenarios/enterprise.yaml")
    logical = build_logical_plan(scenario, "p1-single-veth")
    with pytest.raises(ValueError, match="routed_vlan"):
        build_wan_recovery_commands(logical)


def test_p1_service_fault_control_smoke_covers_fail_open_inputs(
    tmp_path: Path,
) -> None:
    out = tmp_path / "p1-service-fault-smoke"
    payload = run_service_control_plane_smoke(out)

    assert payload["status"] == "PASS"
    assert payload["evidence_class"] == "control-plane-self-test"
    assert payload["device_evidence"] is False
    assert payload["summary"] == {"total": 8, "pass": 8, "fail": 0}
    assert {item["id"] for item in payload["cases"]} == {
        "service-http-200",
        "service-http-429",
        "service-http-503",
        "service-tls-cert-invalid",
        "service-tls-cert-expired",
        "service-tls-reset",
        "service-http-malformed",
        "service-https-unreachable",
    }
    by_id = {item["id"]: item for item in payload["cases"]}
    assert by_id["service-http-429"]["observed"]["retry_after"] == "30"
    assert by_id["service-tls-cert-expired"]["observed"]["observed"] == (
        "certificate-expired"
    )
    assert verify_service_control_plane_smoke(out)

    (out / "summary.md").write_text("tampered\n", encoding="utf-8")
    assert not verify_service_control_plane_smoke(out)


def test_p1_eastwest_control_smoke_covers_rtsp_onvif_mqtt(
    tmp_path: Path,
) -> None:
    out = tmp_path / "p1-eastwest-smoke"
    payload = run_eastwest_control_plane_smoke(out)

    assert payload["status"] == "PASS"
    assert payload["evidence_class"] == "control-plane-self-test"
    assert payload["device_evidence"] is False
    assert payload["summary"] == {"total": 5, "pass": 5, "fail": 0}
    assert {item["id"] for item in payload["cases"]} == {
        "rtsp-options-allowed",
        "rtsp-get-denied",
        "onvif-device-service-allowed",
        "onvif-wrong-path-denied",
        "mqtt-connect-publish-ping-allowed",
    }
    assert verify_eastwest_control_plane_smoke(out)
    (out / "eastwest.log").write_text("tampered\n", encoding="utf-8")
    assert not verify_eastwest_control_plane_smoke(out)


def test_p1_onboarding_control_smoke_covers_dhcp_and_ra(
    tmp_path: Path,
) -> None:
    out = tmp_path / "p1-onboarding-smoke"
    payload = run_onboarding_control_plane_smoke(out)

    assert payload["status"] == "PASS"
    assert payload["evidence_class"] == "control-plane-self-test"
    assert payload["device_evidence"] is False
    assert payload["summary"] == {"total": 8, "pass": 8, "fail": 0}
    assert {item["id"] for item in payload["cases"]} == {
        "dhcpv4-offer-with-dns",
        "dhcpv4-dns-omitted",
        "dhcpv4-short-lease",
        "dhcpv6-advertise-with-dns",
        "dhcpv6-dns-omitted",
        "ra-prefix-and-rdnss",
        "ra-dns-omitted",
        "ipv6-only-fallback-state",
    }
    assert verify_onboarding_control_plane_smoke(out)
    (out / "summary.json").write_text("{}", encoding="utf-8")
    assert not verify_onboarding_control_plane_smoke(out)
