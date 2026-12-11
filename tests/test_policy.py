"""src.policy 的端点粒度、ACL/MUD 与 ASN 回退测试。"""

from __future__ import annotations

import json

import pytest

from src.policy import (
    ConsensusApproval,
    Endpoint,
    build_consensus_policy,
    build_policy,
    choose_granularity,
    endpoints_from_evidence,
)
from src.schema import Evidence, EvidenceLevel, Granularity, RuleFormat


def _egress(detail: str, suffix: str = "1") -> Evidence:
    return Evidence(
        id=f"E-EGRESS-{suffix}",
        firmware_id="FW-TEST",
        check_code="EGRESS_FIXED_CLOUD_ENDPOINT",
        level=EvidenceLevel.E3,
        confidence=0.4,
        raw_ref=f"etc/config:{suffix}",
        detail=detail,
    )


def test_endpoints_from_evidence_dedupes_hosts() -> None:
    evidence = [
        _egress("静态发现 https 外联地址 host=api.vendor.com；", "1"),
        _egress("静态发现 https 外联地址 host=api.vendor.com；", "2"),
        _egress("静态发现 http 外联地址 host=www.example.org；", "3"),
        Evidence(
            id="E-CRED-1",
            firmware_id="FW-TEST",
            check_code="CRED_DEFAULT_ADMIN_WEB",
            level=EvidenceLevel.E3,
            confidence=0.5,
            raw_ref="etc/passwd:1",
            detail="host=not-an-egress.example",
        ),
    ]

    endpoints = endpoints_from_evidence(evidence)

    assert [(item.host, item.port) for item in endpoints] == [
        ("api.vendor.com", 443),
        ("www.example.org", 80),
    ]
    assert endpoints[0].evidence_id == "E-EGRESS-1"


def test_consensus_permits_only_endpoints_seen_in_all_three_runs() -> None:
    stable = Endpoint("update.vendor.example", 443)
    consensus = build_consensus_policy(
        "FW-TEST",
        [
            [stable, Endpoint("one.thirdparty.example", 443)],
            [stable, Endpoint("two.thirdparty.example", 443)],
            [stable],
        ],
        ["run-1", "run-2", "run-3"],
        rollback_ref="rollback-1",
        generated_at="2026-12-10T00:00:00+08:00",
    )

    assert consensus.policy.rules == [
        "permit tcp any host update.vendor.example eq 443"
    ]
    assert consensus.policy.approval_status == "pending"
    assert consensus.policy.approval_ref is None
    assert consensus.policy.lease_expires_at == "2026-12-10T16:00:00+00:00"
    assert consensus.policy.source_run_ids == ["run-1", "run-2", "run-3"]
    assert [item.host for item in consensus.stable_endpoints] == [
        "update.vendor.example"
    ]
    assert [item.host for item in consensus.pending_expansion_endpoints] == [
        "one.thirdparty.example",
        "two.thirdparty.example",
    ]


def test_transient_endpoint_requires_explicit_approval_document() -> None:
    stable = Endpoint("update.vendor.example", 443)
    transient = Endpoint("diagnostic.vendor.example", 8443)
    consensus = build_consensus_policy(
        "FW-TEST",
        [[stable, transient], [stable], [stable]],
        ["run-1", "run-2", "run-3"],
        rollback_ref="rollback-1",
        generated_at="2026-12-10T00:00:00+08:00",
        approval=ConsensusApproval(
            approved_by="security-reviewer",
            approved_at="2026-12-10T01:00:00+08:00",
            reference="approvals/fw-test.json",
            endpoints=(transient,),
        ),
    )

    assert consensus.policy.approval_status == "approved"
    assert consensus.policy.approval_ref == "approvals/fw-test.json"
    assert consensus.policy.rules == [
        "permit tcp any host diagnostic.vendor.example eq 8443",
        "permit tcp any host update.vendor.example eq 443",
    ]
    assert consensus.pending_expansion_endpoints == ()


def test_consensus_rejects_long_lease_and_unobserved_approval() -> None:
    endpoint = Endpoint("update.vendor.example", 443)
    with pytest.raises(ValueError, match="24"):
        build_consensus_policy(
            "FW-TEST",
            [[endpoint], [endpoint], [endpoint]],
            ["run-1", "run-2", "run-3"],
            rollback_ref="rollback-1",
            generated_at="2026-12-10T00:00:00+08:00",
            lease_hours=25,
        )
    with pytest.raises(ValueError, match="未观测"):
        build_consensus_policy(
            "FW-TEST",
            [[endpoint], [endpoint], [endpoint]],
            ["run-1", "run-2", "run-3"],
            rollback_ref="rollback-1",
            generated_at="2026-12-10T00:00:00+08:00",
            approval=ConsensusApproval(
                approved_by="security-reviewer",
                approved_at="2026-12-10T01:00:00+08:00",
                reference="approvals/fw-test.json",
                endpoints=(Endpoint("made-up.example", 443),),
            ),
        )


def test_consensus_can_emit_fail_closed_empty_policy() -> None:
    consensus = build_consensus_policy(
        "FW-EMPTY",
        [[], [], []],
        ["run-1", "run-2", "run-3"],
        rollback_ref="rollback-empty",
        generated_at="2026-12-10T00:00:00+08:00",
        allow_empty_runs=True,
    )

    assert consensus.policy.rules == []
    assert consensus.policy.approval_status == "not_requested"
    assert consensus.source_run_ids == ("run-1", "run-2", "run-3")


def test_asn_fallback_preserves_udp_protocol() -> None:
    policy = build_policy(
        "FW-UDP",
        [Endpoint("203.0.113.10", 123, scheme="udp")],
        rollback_ref="rollback-udp",
    )

    assert policy.rules == [
        "permit udp any host 203.0.113.10 eq 123  "
        "# asn-fallback: no ASN mapping"
    ]


def test_choose_granularity_fqdn_vendor_asn() -> None:
    fqdn = [Endpoint("api.vendor.com"), Endpoint("www.other.com")]
    assert choose_granularity(fqdn) is Granularity.FQDN

    vendor_group = [Endpoint("a.tenda.com.cn"), Endpoint("b.tenda.com.cn")]
    assert (
        choose_granularity(vendor_group, vendor_map={"tenda.com.cn": "Tenda"})
        is Granularity.VENDOR_GROUP
    )

    assert choose_granularity([Endpoint("203.0.113.10")]) is Granularity.ASN
    assert choose_granularity([]) is Granularity.FQDN


def test_build_acl_fqdn_policy() -> None:
    policy = build_policy(
        "FW-TEST",
        [Endpoint("api.vendor.com"), Endpoint("www.other.com", scheme="http", port=80)],
        rollback_ref="rb-FW-TEST-1",
    )

    assert policy.granularity is Granularity.FQDN
    assert policy.rule_format is RuleFormat.ACL
    assert policy.asn_fallback is False
    assert policy.rollback_ref == "rb-FW-TEST-1"
    assert policy.rules == [
        "permit tcp any host api.vendor.com eq 443",
        "permit tcp any host www.other.com eq 80",
    ]


def test_build_vendor_group_policy() -> None:
    policy = build_policy(
        "FW-TEST",
        [Endpoint("a.tenda.com.cn", vendor="Tenda"), Endpoint("b.tenda.com.cn", vendor="Tenda")],
        granularity=Granularity.VENDOR_GROUP,
        rollback_ref="rb-FW-TEST-2",
    )

    assert policy.granularity is Granularity.VENDOR_GROUP
    assert policy.rules == ["permit tcp any vendor-group Tenda eq 443"]


def test_asn_fallback_is_explicit() -> None:
    policy = build_policy(
        "FW-TEST",
        [Endpoint("203.0.113.10")],
        rollback_ref="rb-FW-TEST-3",
    )

    assert policy.granularity is Granularity.ASN
    assert policy.asn_fallback is True
    assert "asn-fallback" in policy.rules[0]

    mapped = build_policy(
        "FW-TEST",
        [Endpoint("203.0.113.10")],
        rollback_ref="rb-FW-TEST-4",
        asn_map={"203.0.113.10": "64500"},
    )

    assert mapped.granularity is Granularity.ASN
    assert mapped.asn_fallback is True
    assert mapped.rules == ["permit tcp any asn 64500 eq 443"]


def test_mud_rules_are_json() -> None:
    policy = build_policy(
        "FW-TEST",
        [Endpoint("api.vendor.com")],
        rollback_ref="rb-FW-TEST-5",
        rule_format=RuleFormat.MUD,
    )

    assert policy.rule_format is RuleFormat.MUD
    payload = json.loads(policy.rules[0])
    assert payload["allow"]["host"] == "api.vendor.com"
    assert payload["allow"]["granularity"] == "fqdn"
    assert payload["allow"]["port"] == 443


def test_build_policy_can_emit_deny_for_rejected_admission() -> None:
    acl = build_policy(
        "FW-TEST",
        [Endpoint("api.vendor.com")],
        rollback_ref="rb-FW-TEST-deny",
        action="deny",
    )
    mud = build_policy(
        "FW-TEST",
        [Endpoint("api.vendor.com")],
        rollback_ref="rb-FW-TEST-deny",
        rule_format=RuleFormat.MUD,
        action="deny",
    )

    assert acl.rules == ["deny tcp any host api.vendor.com eq 443"]
    assert json.loads(mud.rules[0])["deny"]["host"] == "api.vendor.com"


def test_build_policy_requires_rollback_and_vendor() -> None:
    with pytest.raises(ValueError):
        build_policy("FW-TEST", [Endpoint("api.vendor.com")], rollback_ref="")
    with pytest.raises(ValueError):
        build_policy(
            "FW-TEST",
            [Endpoint("a.tenda.com.cn")],
            granularity=Granularity.VENDOR_GROUP,
            rollback_ref="rb-FW-TEST-6",
        )
    with pytest.raises(ValueError, match="action"):
        build_policy(
            "FW-TEST",
            [Endpoint("api.vendor.com")],
            rollback_ref="rb-FW-TEST-6",
            action="allow",
        )


def test_build_policy_empty_endpoints() -> None:
    policy = build_policy("FW-TEST", [], rollback_ref="rb-FW-TEST-7")

    assert policy.granularity is Granularity.FQDN
    assert policy.rules == []
    assert policy.asn_fallback is False
