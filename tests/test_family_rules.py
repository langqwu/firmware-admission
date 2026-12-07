"""§4.2 规则表：三档等级与匹配条件的单元测试（G3 的 10 组构造样例）。"""

from __future__ import annotations

import pytest

from src.family import rules


def test_single_file_is_possible_two_files_are_confirmed() -> None:
    # 校准：单个共享文件只作线索，≥2 个共享文件才算确认
    assert rules.level_for_object("file") == "possible"
    assert rules.level_for_object("file2") == "confirmed"


def test_cert_is_likely() -> None:
    assert rules.level_for_object("cert") == "likely"


def test_cert_identity_is_likely() -> None:
    # 同一 subject+issuer（同厂商自签证书/CA）但公钥已换 → 很可能
    assert rules.level_for_object("cert_id") == "likely"


def test_cred_template_is_likely() -> None:
    assert rules.level_for_object("cred") == "likely"


def test_sdk_is_possible_only() -> None:
    assert rules.level_for_object("sdk") == "possible"


def test_endpoint_needs_two_shared_and_high_overlap() -> None:
    a = ["a.example.com", "b.example.com", "c.example.com"]
    b = ["a.example.com", "b.example.com", "c.example.com", "d.example.com"]
    assert rules.endpoint_match(a, b)  # 共同 3 个，Jaccard 0.75


def test_endpoint_single_shared_domain_rejected() -> None:
    assert not rules.endpoint_match(["a.example.com"], ["a.example.com", "b.example.com"])


def test_endpoint_low_jaccard_rejected() -> None:
    a = ["a.example.com", "b.example.com"]
    b = ["a.example.com", "b.example.com", "c", "d", "e"]
    assert rules.jaccard(a, b) < rules.ENDPOINT_JACCARD
    assert not rules.endpoint_match(a, b)


def test_best_level_takes_highest_and_none_when_empty() -> None:
    assert rules.best_level(["sdk", "cert"]) == "likely"
    assert rules.best_level(["sdk", "file"]) == "possible"
    assert rules.best_level(["file", "file2", "cert"]) == "confirmed"
    assert rules.best_level([]) is None


def test_check_code_maps_to_shared_object() -> None:
    assert rules.object_for_check("CRED_DEFAULT_ADMIN_WEB") == "cred"
    assert rules.object_for_check("UNAUTH_MGMT_ENDPOINT") == "file"
    assert rules.object_for_check("EGRESS_FIXED_CLOUD_ENDPOINT") == "endpoint"


def test_unknown_check_code_and_action_rejected() -> None:
    with pytest.raises(ValueError):
        rules.object_for_check("WHATEVER_CODE")
    with pytest.raises(ValueError):
        rules.action_for("guessed")


def test_actions_match_plan_table() -> None:
    assert rules.action_for("confirmed") == "block"
    assert rules.action_for("likely") == "monitor"
    assert rules.action_for("possible") == "upgrade"
