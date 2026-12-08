from __future__ import annotations

from pathlib import Path

import pytest

from src.contract import verify_manifest, write_contract_package
from src.policy import Endpoint
from src.schema import Decision, Evidence, Firmware, Granularity, Policy, RuleFormat


def sample_package(tmp_path: Path):
    firmware = Firmware(
        id="A2",
        vendor="D-Link",
        model="DCS-960L",
        version="1.07.102",
        sha256="a" * 64,
        source_url="https://example.invalid/fw.bin",
    )
    evidence = [
        Evidence(
            id="E-A2-0001",
            firmware_id="A2",
            check_code="CRED_DEFAULT_ADMIN_WEB",
            level="E1",
            confidence=0.9,
            raw_ref="materials/firmae/dcs_login_home_headers.txt:1",
            detail="默认口令可登录",
        )
    ]
    decision = Decision(
        firmware_id="A2",
        verdict="reject",
        confidence=0.9,
        reasons=["Critical E1"],
        evidence_ids=["E-A2-0001"],
        exposure=0.93,
    )
    policy = Policy(
        firmware_id="A2",
        granularity=Granularity.FQDN,
        rule_format=RuleFormat.MUD,
        rules=["permit tcp any host signal.auto.mydlink.com eq 443"],
        rollback_ref="nft delete table inet admission_a2",
    )
    return write_contract_package(
        tmp_path / "contract",
        firmware,
        decision,
        evidence,
        policy,
        [Endpoint("signal.auto.mydlink.com", 443, "https")],
        scenario="campus",
        generated_at="2026-12-08T12:00:00+08:00",
        ttl_hours=24,
        mud_url="https://example.invalid/mud/a2.json",
    )


def test_contract_package_writes_expected_files_and_verifies(tmp_path: Path) -> None:
    package = sample_package(tmp_path)
    assert package.files == [
        "admission.json",
        "evidence.json",
        "policy.acl.json",
        "policy.mud.json",
        "rollback.json",
    ]
    assert all((package.out_dir / name).is_file() for name in package.files)
    assert verify_manifest(package.out_dir)


def test_contract_manifest_detects_tampering(tmp_path: Path) -> None:
    package = sample_package(tmp_path)
    target = package.out_dir / "evidence.json"
    target.write_text("{}\n", encoding="utf-8")
    assert not verify_manifest(package.out_dir)


def test_contract_requires_rollback_reference(tmp_path: Path) -> None:
    firmware = Firmware("A2", "D-Link", "DCS-960L", "1.0", "a" * 64, "")
    decision = Decision("A2", "conditional", 0.5, [], [])
    policy = Policy("A2", Granularity.FQDN, RuleFormat.ACL, [])
    with pytest.raises(ValueError, match="rollback_ref"):
        write_contract_package(
            tmp_path / "contract",
            firmware,
            decision,
            [],
            policy,
            [Endpoint("signal.auto.mydlink.com", 443, "https")],
            scenario="campus",
            generated_at="2026-12-08T12:00:00+08:00",
            ttl_hours=24,
            mud_url="https://example.invalid/mud/a2.json",
        )
