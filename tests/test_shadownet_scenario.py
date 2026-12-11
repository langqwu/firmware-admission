from __future__ import annotations

from pathlib import Path

import pytest

from src.config import load_yaml
from src.shadownet.scenario import load_scenario, load_scenarios, validate_scenario

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SCENARIOS = PROJECT_ROOT / "configs" / "scenarios"


def _campus_data() -> dict:
    return load_yaml(SCENARIOS / "campus.yaml")


def test_load_campus():
    scenario = load_scenario(SCENARIOS / "campus.yaml")
    assert scenario.meta.id == "campus"
    assert scenario.meta.profile == "campus_guest"
    assert scenario.guest.ip == "192.168.0.1"
    assert scenario.guest.sink_ip == "192.168.0.250"
    assert scenario.egress_default == "allow"
    assert {segment.id for segment in scenario.segments} == {
        "iot",
        "mgmt",
        "shadow",
        "internet",
    }
    assert {service.name for service in scenario.services} == {
        "dns",
        "ntp",
        "http",
        "https",
    }
    assert scenario.compliance.assurance_min == 0.6
    assert scenario.risk.unknown_egress == "conditional"
    assert scenario.capture.ifaces == ("guest_tap",)
    assert any(rule.host == "api.vendor.example" for rule in scenario.egress_allow)


def test_load_enterprise():
    scenario = load_scenario(SCENARIOS / "enterprise.yaml")
    assert scenario.meta.profile == "enterprise_intranet"
    assert scenario.egress_default == "deny"
    assert scenario.risk.unknown_egress == "deny"
    assert [rule.port for rule in scenario.ingress_rules] == [443]
    assert scenario.compliance.assurance_min == 0.7
    assert scenario.risk.overrides["EGRESS_FIXED_CLOUD_ENDPOINT"]["severity"] == "High"
    assert any(rule.host == "api.vendor.example" for rule in scenario.egress_deny)


def test_campus_and_enterprise_differ():
    campus = load_scenario(SCENARIOS / "campus.yaml")
    enterprise = load_scenario(SCENARIOS / "enterprise.yaml")
    assert campus.egress_default != enterprise.egress_default
    assert campus.ingress_rules != enterprise.ingress_rules
    assert campus.egress_allow != enterprise.egress_allow
    assert any(rule.host == "api.vendor.example" for rule in campus.egress_allow)
    assert any(rule.host == "api.vendor.example" for rule in enterprise.egress_deny)


def test_validate_accepts_both_scenarios():
    validate_scenario(_campus_data(), source="campus")
    validate_scenario(load_yaml(SCENARIOS / "enterprise.yaml"), source="enterprise")


def test_load_scenarios_returns_all_scenarios():
    scenarios = load_scenarios(SCENARIOS)
    assert set(scenarios) == {"campus", "enterprise", "p1-eastwest"}


def test_load_p1_eastwest_protocols():
    scenario = load_scenario(SCENARIOS / "p1-eastwest.yaml")
    assert scenario.meta.profile == "enterprise_intranet"
    assert {service.kind for service in scenario.services} >= {
        "rtsp",
        "onvif",
        "mqtt",
    }
    assert {rule.host for rule in scenario.egress_allow} >= {
        "10.99.99.10",
        "10.99.0.30",
    }


def _bad_cidr(data):
    data["segments"][0]["cidr"] = "192.168.0.0/33"


def _duplicate_segment(data):
    data["segments"][1]["id"] = "iot"


def _guest_outside(data):
    data["guest"]["ip"] = "10.0.0.1"


def _sink_equals_guest(data):
    data["guest"]["sink_ip"] = "192.168.0.1"


def _sink_outside(data):
    data["guest"]["sink_ip"] = "10.0.0.250"


def _service_listen_outside(data):
    data["services"][0]["listen"] = "172.16.0.53"


def _bad_service_port(data):
    data["services"][0]["port"] = 0


def _bad_service_kind(data):
    data["services"][0]["kind"] = "ftp"


def _bad_record_ip(data):
    data["services"][0]["records"]["api.vendor.example"] = "not-an-ip"


def _bad_route_status(data):
    data["services"][2]["routes"][0]["status"] = 99


def _bad_ingress_src(data):
    data["ingress"]["rules"][0]["src"] = "nope"


def _bad_ingress_port(data):
    data["ingress"]["rules"][0]["port"] = 0


def _bad_ingress_default(data):
    data["ingress"]["default"] = "maybe"


def _bad_egress_port(data):
    data["egress"]["allow"][0]["port"] = 70000


def _bad_egress_scheme(data):
    data["egress"]["allow"][0]["scheme"] = "ftp"


def _bad_egress_default(data):
    data["egress"]["default"] = "maybe"


def _bad_meta_id(data):
    data["meta"]["id"] = "other"


def _bad_profile(data):
    data["meta"]["profile"] = "unknown"


def _bad_required_check(data):
    data["compliance"]["required_checks"].append("NOT_A_CHECK")


def _bad_risk_code(data):
    data["risk"]["overrides"]["NOT_A_CHECK"] = {"severity": "High", "weight": 0.8}


def _bad_risk_weight(data):
    data["risk"]["overrides"]["EGRESS_PLAINTEXT_CHANNEL"]["weight"] = 0.1


def _bad_capture(data):
    data["capture"]["ifaces"] = []


def _bad_boot_timeout(data):
    data["limits"]["boot_timeout_s"] = 0


def _bad_gateway(data):
    data["segments"][0]["gateway"] = "10.0.0.1"


def _bad_prefix(data):
    data["guest"]["prefix"] = 33


def _bad_ownership(data):
    data["guest"]["ownership"] = "vm"


@pytest.mark.parametrize(
    ("mutator", "message"),
    [
        (_bad_cidr, "CIDR"),
        (_duplicate_segment, "重复"),
        (_guest_outside, "guest.ip"),
        (_sink_equals_guest, "sink_ip"),
        (_sink_outside, "sink_ip"),
        (_service_listen_outside, "不在任何网段"),
        (_bad_service_port, "port"),
        (_bad_service_kind, "kind"),
        (_bad_record_ip, "records"),
        (_bad_route_status, "status"),
        (_bad_ingress_src, "src"),
        (_bad_ingress_port, "port"),
        (_bad_ingress_default, "ingress.default"),
        (_bad_egress_port, "port"),
        (_bad_egress_scheme, "非法端点"),
        (_bad_egress_default, "egress.default"),
        (_bad_meta_id, "meta.id"),
        (_bad_profile, "profile"),
        (_bad_required_check, "required_checks"),
        (_bad_risk_code, "risk.overrides"),
        (_bad_risk_weight, "weight"),
        (_bad_capture, "capture.ifaces"),
        (_bad_boot_timeout, "boot_timeout_s"),
        (_bad_gateway, "gateway"),
        (_bad_prefix, "prefix"),
        (_bad_ownership, "ownership"),
    ],
)
def test_invalid_modifications(mutator, message):
    data = _campus_data()
    mutator(data)
    with pytest.raises(ValueError, match=message):
        validate_scenario(data, source="campus")
