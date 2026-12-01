from __future__ import annotations

from pathlib import Path

import pytest

from src.policy import endpoints_from_evidence
from src.shadownet.capture import Flow
from src.shadownet.evidence_map import (
    classify_host,
    evidence_from_flows,
    load_mapping,
)
from src.shadownet.scenario import load_scenario

PROJECT_ROOT = Path(__file__).resolve().parents[1]
MAPPING = PROJECT_ROOT / "configs" / "shadownet" / "runtime_mapping.yaml"
SCENARIOS = PROJECT_ROOT / "configs" / "scenarios"


def _campus():
    return load_scenario(SCENARIOS / "campus.yaml")


def _flow(flow_id: int, **kwargs) -> Flow:
    base = dict(
        flow_id=flow_id,
        first_frame=flow_id,
        last_frame=flow_id,
        ts_first=1_700_000_000.0 + flow_id,
        proto="tcp",
        src="192.168.0.1",
        sport=40000 + flow_id,
        dst="192.168.0.250",
        dport=443,
        bytes=120,
        response_seen=True,
        frames=[flow_id],
    )
    base.update(kwargs)
    return Flow(**base)


def _dns_flow(flow_id: int, name: str) -> Flow:
    return _flow(flow_id, proto="udp", dport=53, dst="192.168.0.2", domain=name, bytes=36)


def _evidence(flows, **overrides):
    mapping = load_mapping(MAPPING)
    kwargs = {"firmware_id": "A2", "run_id": "run-1", "pcap_ref": "run-1/flows.jsonl"}
    kwargs.update(overrides)
    return evidence_from_flows(flows, mapping, _campus(), **kwargs)


def test_allowed_host_with_response_is_e1():
    flows = [
        _dns_flow(1, "api.vendor.example"),
        _flow(2, tls_sni="api.vendor.example"),
    ]
    evidence, stats = _evidence(flows)
    assert len(evidence) == 1
    item = evidence[0]
    assert item.check_code == "EGRESS_FIXED_CLOUD_ENDPOINT"
    assert item.level.value == "E1"
    assert item.confidence == 0.9
    assert "host=api.vendor.example" in item.detail
    assert "https://api.vendor.example:443" in item.detail
    assert item.raw_ref.endswith("#flow=1")
    assert stats["by_code"] == {"EGRESS_FIXED_CLOUD_ENDPOINT": 1}


def test_allowed_host_with_dns_only_is_e2():
    evidence, _stats = _evidence([_dns_flow(1, "api.vendor.example")])
    assert len(evidence) == 1
    assert evidence[0].level.value == "E2"
    assert evidence[0].confidence == 0.7


def test_denied_host_contact_is_unregistered_third_party():
    flows = [
        _dns_flow(1, "telemetry.thirdparty.example"),
        _flow(2, tls_sni="telemetry.thirdparty.example"),
    ]
    evidence, stats = _evidence(flows)
    assert [item.check_code for item in evidence] == ["EGRESS_UNREGISTERED_THIRD_PARTY"]
    assert evidence[0].confidence == 0.95
    assert "class=denied" in evidence[0].detail
    assert stats["hosts"]["telemetry.thirdparty.example"] == "denied"


def test_unknown_host_is_mapped_but_unattributed_flow_is_not(tmp_path):
    flows = [
        _dns_flow(1, "collector.random.example"),
        _flow(2, tls_sni="collector.random.example"),
        _flow(3, dport=8080, bytes=10, response_seen=False),
    ]
    evidence, stats = _evidence(flows, run_id="run-2")
    assert [item.check_code for item in evidence] == ["EGRESS_UNREGISTERED_THIRD_PARTY"]
    assert stats["unattributed_flows"] == 1
    assert stats["unmapped_flows"] == 1
    assert stats["mapped_flows"] == 2


def test_plaintext_http_is_e1_and_policy_can_extract_endpoint():
    flows = [
        _flow(1, dport=80, http_method="GET", http_host="api.vendor.example", bytes=82),
    ]
    evidence, _stats = _evidence(flows)
    codes = {item.check_code for item in evidence}
    assert "EGRESS_PLAINTEXT_CHANNEL" in codes
    endpoints = endpoints_from_evidence(evidence)
    assert endpoints and endpoints[0].host == "api.vendor.example"
    assert endpoints[0].port == 80


def test_each_code_host_pair_emits_once():
    flows = [
        _dns_flow(1, "api.vendor.example"),
        _dns_flow(2, "api.vendor.example"),
        _flow(3, tls_sni="api.vendor.example"),
    ]
    evidence, _stats = _evidence(flows)
    assert len(evidence) == 1
    assert evidence[0].raw_ref.endswith("#flow=1")


def test_ids_are_deterministic_in_flow_order():
    flows = [
        _dns_flow(1, "api.vendor.example"),
        _flow(2, tls_sni="api.vendor.example"),
        _dns_flow(3, "telemetry.thirdparty.example"),
        _flow(4, tls_sni="telemetry.thirdparty.example"),
    ]
    first, _ = _evidence(flows)
    second, _ = _evidence(flows)
    assert [item.id for item in first] == [item.id for item in second]
    assert [item.id for item in first] == [
        "E-RT-A2-E1-001",
        "E-RT-A2-E1-002",
    ]


def test_evidence_is_accepted_by_assess_exposure():
    from src.exposure import assess_exposure, load_checks

    flows = [
        _dns_flow(1, "api.vendor.example"),
        _flow(2, tls_sni="api.vendor.example"),
        _dns_flow(3, "telemetry.thirdparty.example"),
        _flow(4, tls_sni="telemetry.thirdparty.example"),
    ]
    evidence, _stats = _evidence(flows)
    result = assess_exposure(
        evidence, load_checks(), assurance_min=_campus().compliance.assurance_min
    )
    assert result.exposure is not None
    assert result.verdict is not None
    assert "EGRESS_FIXED_CLOUD_ENDPOINT" in result.per_check
    found = [code for code, item in result.per_check.items() if item.get("status") == "found"]
    assert "EGRESS_UNREGISTERED_THIRD_PARTY" in found


def test_classify_host_uses_scenario_lists():
    scenario = _campus()
    assert classify_host("api.vendor.example", scenario) == "allowed"
    assert classify_host("telemetry.thirdparty.example", scenario) == "denied"
    assert classify_host("other.example", scenario) == "unknown"


def test_unknown_check_code_rejected(tmp_path):
    bad = tmp_path / "bad.yaml"
    bad.write_text(
        "version: 1\nrules:\n"
        "  - id: x\n    check_code: NOT_A_CHECK\n    host_class: any\n"
        "    require: [dns]\n    level: E2\n    confidence: 0.5\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError):
        load_mapping(bad)


@pytest.mark.parametrize(
    "body",
    [
        "    require: []\n",
        "    require: [dns]\n    level: E9\n",
        "    require: [nope]\n    level: E2\n",
        "    require: [dns]\n    level: E2\n    confidence: 1.5\n",
    ],
)
def test_invalid_rules_rejected(tmp_path, body):
    prefix = (
        "version: 1\nrules:\n"
        "  - id: x\n    check_code: EGRESS_FIXED_CLOUD_ENDPOINT\n    host_class: any\n"
    )
    bad = tmp_path / "bad.yaml"
    bad.write_text(prefix + body, encoding="utf-8")
    with pytest.raises(ValueError):
        load_mapping(bad)


def test_udp_flow_yields_udp_endpoint_and_rule():
    flows = [
        _dns_flow(1, "ntp1.vendor.example"),
        _flow(2, proto="udp", dport=123, domain="ntp1.vendor.example", bytes=48),
    ]
    evidence, _stats = _evidence(flows)
    assert len(evidence) == 1
    assert evidence[0].level.value == "E2"
    assert "udp://ntp1.vendor.example:123" in evidence[0].detail

    from src.policy import build_policy, endpoints_from_evidence

    endpoints = endpoints_from_evidence(evidence)
    assert endpoints[0].scheme == "udp"
    policy = build_policy("A2", endpoints, rollback_ref="nft delete table inet x")
    assert "permit udp any host ntp1.vendor.example eq 123" in policy.rules


def test_udp_flow_yields_udp_endpoint_and_rule():
    flows = [
        _dns_flow(1, "ntp1.vendor.example"),
        _flow(2, proto="udp", dport=123, domain="ntp1.vendor.example", bytes=48),
    ]
    evidence, _stats = _evidence(flows)
    assert len(evidence) == 1
    assert evidence[0].level.value == "E2"
    assert "udp://ntp1.vendor.example:123" in evidence[0].detail

    from src.policy import build_policy, endpoints_from_evidence

    endpoints = endpoints_from_evidence(evidence)
    assert endpoints[0].scheme == "udp"
    policy = build_policy("A2", endpoints, rollback_ref="nft delete table inet x")
    assert "permit udp any host ntp1.vendor.example eq 123" in policy.rules
