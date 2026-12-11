from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

import pytest

from src.contract import verify_manifest, write_contract_package
from src.policy import Endpoint
from src.schema import Decision, Evidence, Firmware, Granularity, Policy, RuleFormat

CONTRACT_FILES = (
    "admission.json",
    "evidence.json",
    "policy.acl.json",
    "policy.mud.json",
    "policy.provenance.json",
    "rollback.json",
)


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
        rules=["deny tcp any host signal.auto.mydlink.com eq 443"],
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
        "policy.provenance.json",
        "rollback.json",
    ]
    assert all((package.out_dir / name).is_file() for name in package.files)
    mud = json.loads(
        (package.out_dir / "policy.mud.json").read_text(encoding="utf-8")
    )
    acls = mud["ietf-access-control-list:acls"]["acl"]
    assert {
        ace["actions"]["forwarding"]
        for acl in acls
        for ace in acl["aces"]["ace"]
    } == {"drop"}
    provenance = json.loads(
        (package.out_dir / "policy.provenance.json").read_text(encoding="utf-8")
    )
    assert provenance["origin"] == "observed-recommendation"
    assert provenance["may_expand_permissions"] is False
    assert provenance["signature"]["verified"] is False
    assert provenance["artifacts"]["policy_acl_sha256"]
    assert provenance["artifacts"]["policy_intent_sha256"]
    assert provenance["artifacts"]["mud_sha256"]
    assert verify_manifest(package.out_dir)


def test_contract_writer_rejects_dirty_directory_without_deleting_files(
    tmp_path: Path,
) -> None:
    dirty = tmp_path / "contract"
    dirty.mkdir()
    stale = dirty / "stale.txt"
    stale.write_text("user data\n", encoding="utf-8")

    with pytest.raises(ValueError, match="未允许文件"):
        sample_package(tmp_path)

    assert stale.read_text(encoding="utf-8") == "user data\n"


def test_contract_writer_rejects_directory_entry_without_deleting_it(
    tmp_path: Path,
) -> None:
    dirty = tmp_path / "contract"
    dirty.mkdir()
    nested = dirty / "nested"
    nested.mkdir()

    with pytest.raises(ValueError, match="未允许文件"):
        sample_package(tmp_path)

    assert nested.is_dir()


def test_contract_writer_rejects_symlink_in_existing_directory(
    tmp_path: Path,
) -> None:
    dirty = tmp_path / "contract"
    dirty.mkdir()
    target = tmp_path / "outside.txt"
    target.write_text("outside\n", encoding="utf-8")
    link = dirty / "admission.json"
    try:
        os.symlink(target, link)
    except OSError as exc:
        pytest.skip(f"当前环境不能创建 symlink: {exc}")

    with pytest.raises(ValueError, match="非普通文件"):
        sample_package(tmp_path)


def test_contract_writer_rejects_hardlink_without_overwriting_target(
    tmp_path: Path,
) -> None:
    dirty = tmp_path / "contract"
    dirty.mkdir()
    outside = tmp_path / "outside-user-data.json"
    outside.write_text("user owned content\n", encoding="utf-8")
    link = dirty / "admission.json"
    try:
        os.link(outside, link)
    except OSError as exc:
        pytest.skip(f"当前环境不能创建 hardlink: {exc}")

    with pytest.raises(ValueError, match="硬链接"):
        sample_package(tmp_path)

    assert outside.read_text(encoding="utf-8") == "user owned content\n"
    assert os.stat(outside).st_nlink == 2


def test_contract_writer_rejects_symlink_root(tmp_path: Path) -> None:
    real = tmp_path / "real"
    real.mkdir()
    linked = tmp_path / "contract"
    try:
        os.symlink(real, linked, target_is_directory=True)
    except OSError as exc:
        pytest.skip(f"当前环境不能创建目录 symlink: {exc}")

    with pytest.raises(ValueError, match="symlink"):
        sample_package(tmp_path)


def test_contract_writer_self_verifies_after_manifest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("src.contract.verify_manifest", lambda _path: False)
    with pytest.raises(ValueError, match="自校验失败"):
        sample_package(tmp_path)


def test_contract_rejects_permit_policy_for_reject_verdict(tmp_path: Path) -> None:
    firmware = Firmware("A2", "D-Link", "DCS-960L", "1.0", "a" * 64, "")
    decision = Decision("A2", "reject", 0.9, [], [])
    policy = Policy(
        "A2",
        Granularity.FQDN,
        RuleFormat.ACL,
        ["permit tcp any host signal.auto.mydlink.com eq 443"],
        rollback_ref="rb-A2",
    )
    with pytest.raises(ValueError, match="permit"):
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


def test_contract_manifest_detects_tampering(tmp_path: Path) -> None:
    package = sample_package(tmp_path)
    target = package.out_dir / "evidence.json"
    target.write_text("{}\n", encoding="utf-8")
    assert not verify_manifest(package.out_dir)


@pytest.mark.parametrize("missing_name", CONTRACT_FILES)
def test_contract_manifest_rejects_any_missing_entry(
    tmp_path: Path, missing_name: str
) -> None:
    package = sample_package(tmp_path)
    manifest = package.out_dir / "manifest.sha256"
    lines = manifest.read_text(encoding="utf-8").splitlines()
    manifest.write_text(
        "\n".join(line for line in lines if not line.endswith(f"  {missing_name}"))
        + "\n",
        encoding="utf-8",
        newline="\n",
    )
    assert not verify_manifest(package.out_dir)


def test_contract_manifest_rejects_duplicate_entries(tmp_path: Path) -> None:
    package = sample_package(tmp_path)
    manifest = package.out_dir / "manifest.sha256"
    lines = manifest.read_text(encoding="utf-8").splitlines()
    manifest.write_text(
        "\n".join([*lines, lines[0]]) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    assert not verify_manifest(package.out_dir)


def test_contract_manifest_rejects_missing_physical_file(tmp_path: Path) -> None:
    package = sample_package(tmp_path)
    (package.out_dir / "rollback.json").unlink()
    assert not verify_manifest(package.out_dir)


def test_contract_manifest_rejects_extra_package_file(tmp_path: Path) -> None:
    package = sample_package(tmp_path)
    (package.out_dir / "notes.txt").write_text("unregistered\n", encoding="utf-8")
    assert not verify_manifest(package.out_dir)


def test_contract_manifest_rejects_extra_registered_entry(tmp_path: Path) -> None:
    package = sample_package(tmp_path)
    extra = package.out_dir / "extra.json"
    extra.write_text("{}\n", encoding="utf-8")
    digest = hashlib.sha256(extra.read_bytes()).hexdigest()
    manifest = package.out_dir / "manifest.sha256"
    with manifest.open("a", encoding="utf-8", newline="\n") as handle:
        handle.write(f"{digest}  extra.json\n")
    assert not verify_manifest(package.out_dir)


def test_contract_manifest_rejects_hardlinked_contract_file(tmp_path: Path) -> None:
    package = sample_package(tmp_path)
    outside = tmp_path / "outside.json"
    outside.write_text("outside\n", encoding="utf-8")
    target = package.out_dir / "admission.json"
    target.unlink()
    try:
        os.link(outside, target)
    except OSError as exc:
        pytest.skip(f"当前环境不能创建 hardlink: {exc}")

    assert not verify_manifest(package.out_dir)
    assert outside.read_text(encoding="utf-8") == "outside\n"


def test_contract_manifest_rejects_path_traversal(tmp_path: Path) -> None:
    package = sample_package(tmp_path)
    outside = package.out_dir.parent / "outside.json"
    outside.write_text("{}\n", encoding="utf-8")
    digest = hashlib.sha256(outside.read_bytes()).hexdigest()
    manifest = package.out_dir / "manifest.sha256"
    with manifest.open("a", encoding="utf-8", newline="\n") as handle:
        handle.write(f"{digest}  ../outside.json\n")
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


def test_unsigned_manufacturer_mud_cannot_expand_permissions(tmp_path: Path) -> None:
    firmware = Firmware("A2", "D-Link", "DCS-960L", "1.0", "a" * 64, "")
    decision = Decision("A2", "conditional", 0.5, [], [])
    policy = Policy(
        "A2",
        Granularity.FQDN,
        RuleFormat.ACL,
        ["permit tcp any host signal.auto.mydlink.com eq 443"],
        rollback_ref="rb-A2",
    )
    with pytest.raises(ValueError, match="禁止携带 permit"):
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
            approval_status="approved",
            mud_policy_origin="manufacturer-mud",
        )


@pytest.mark.parametrize(
    ("origin", "approval"),
    [
        ("observed-recommendation", "pending"),
        ("observed-recommendation", "approved"),
        ("organization-policy", "pending"),
    ],
)
def test_any_unapproved_or_untrusted_permit_is_rejected(
    tmp_path: Path,
    origin: str,
    approval: str,
) -> None:
    firmware = Firmware("A2", "D-Link", "DCS-960L", "1.0", "a" * 64, "")
    decision = Decision("A2", "conditional", 0.5, [], [])
    policy = Policy(
        "A2",
        Granularity.FQDN,
        RuleFormat.ACL,
        ["permit tcp any host signal.auto.mydlink.com eq 443"],
        rollback_ref="rb-A2",
    )
    with pytest.raises(ValueError, match="禁止携带 permit"):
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
            approval_status=approval,
            mud_policy_origin=origin,
        )


def test_approved_organization_policy_can_emit_permit(tmp_path: Path) -> None:
    firmware = Firmware("A2", "D-Link", "DCS-960L", "1.0", "a" * 64, "")
    decision = Decision("A2", "conditional", 0.5, [], [])
    policy = Policy(
        "A2",
        Granularity.FQDN,
        RuleFormat.ACL,
        ["permit tcp any host signal.auto.mydlink.com eq 443"],
        rollback_ref="rb-A2",
    )
    package = write_contract_package(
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
        approval_status="approved",
        mud_policy_origin="organization-policy",
    )
    provenance = json.loads(
        (package.out_dir / "policy.provenance.json").read_text(encoding="utf-8")
    )
    assert provenance["may_expand_permissions"]
    assert provenance["origin"] == "organization-policy"
    assert verify_manifest(package.out_dir)


@pytest.mark.parametrize(
    ("rule", "message"),
    [
        (" permit tcp any host signal.auto.mydlink.com eq 443", "禁止携带 permit"),
        ("ALLOW tcp any host signal.auto.mydlink.com eq 443", "无法解析"),
        (
            "nft add rule inet filter forward tcp dport 443 accept",
            "无法解析",
        ),
    ],
)
def test_contract_rejects_noncanonical_expansion_bypasses(
    tmp_path: Path,
    rule: str,
    message: str,
) -> None:
    firmware = Firmware("A2", "D-Link", "DCS-960L", "1.0", "a" * 64, "")
    decision = Decision("A2", "conditional", 0.5, [], [])
    policy = Policy(
        "A2",
        Granularity.FQDN,
        RuleFormat.ACL,
        [rule],
        rollback_ref="rb-A2",
    )
    with pytest.raises(ValueError, match=message):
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
            approval_status="pending",
            mud_policy_origin="observed-recommendation",
        )


def test_approved_organization_policy_blocked_when_mud_refresh_due(
    tmp_path: Path,
) -> None:
    firmware = Firmware("A2", "D-Link", "DCS-960L", "1.0", "a" * 64, "")
    decision = Decision("A2", "conditional", 0.5, [], [])
    policy = Policy(
        "A2",
        Granularity.FQDN,
        RuleFormat.ACL,
        ["permit tcp any host signal.auto.mydlink.com eq 443"],
        rollback_ref="rb-A2",
    )
    with pytest.raises(ValueError, match="禁止携带 permit"):
        write_contract_package(
            tmp_path / "contract",
            firmware,
            decision,
            [],
            policy,
            [Endpoint("signal.auto.mydlink.com", 443, "https")],
            scenario="campus",
            generated_at="2026-12-13T12:00:00+08:00",
            mud_last_update="2026-12-08T12:00:00+08:00",
            ttl_hours=24,
            mud_url="https://example.invalid/mud/a2.json",
            approval_status="approved",
            mud_policy_origin="organization-policy",
        )


def test_endpoint_accept_cannot_bypass_empty_policy_rule_gate(
    tmp_path: Path,
) -> None:
    firmware = Firmware("A2", "D-Link", "DCS-960L", "1.0", "a" * 64, "")
    decision = Decision("A2", "conditional", 0.5, [], [])
    policy = Policy(
        "A2",
        Granularity.FQDN,
        RuleFormat.MUD,
        [],
        rollback_ref="rb-A2",
    )
    with pytest.raises(ValueError, match="禁止携带 permit"):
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
            approval_status="pending",
            mud_policy_origin="observed-recommendation",
        )


def test_dcs_golden_contract_manifest_verifies() -> None:
    root = Path(__file__).resolve().parents[1]
    assert verify_manifest(root / "materials/contracts/dcs-runtime")
