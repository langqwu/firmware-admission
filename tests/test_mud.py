from __future__ import annotations

import json
from pathlib import Path

import pytest

from src.mud import build_mud_file, render_mud_json, validate_mud_structure
from src.policy import Endpoint
from src.schema import Firmware

FW = Firmware(
    id="DCS-960L",
    vendor="D-Link",
    model="DCS-960L",
    version="1.07.102",
    sha256="a" * 64,
    source_url="https://example.invalid/fw.bin",
)


def sample_mud() -> dict:
    return build_mud_file(
        FW,
        [
            Endpoint("signal.auto.mydlink.com", 443, "https"),
            Endpoint("ntp1.dlink.com", 123, "udp"),
        ],
        mud_url="https://example.invalid/mud/dcs.json",
        last_update="2026-12-08T12:00:00+08:00",
    )


def test_build_mud_contains_tcp_and_udp_bidirectional_rules() -> None:
    doc = sample_mud()
    acl = doc["ietf-access-control-list:acls"]["acl"]
    assert {item["name"] for item in acl} == {"mud-dcs-960l-from", "mud-dcs-960l-to"}
    from_aces = acl[0]["aces"]["ace"]
    assert {item["matches"]["ipv4"]["protocol"] for item in from_aces} == {6, 17}
    tcp_ace = next(item for item in from_aces if item["matches"]["ipv4"]["protocol"] == 6)
    assert "ietf-acldns:dst-dnsname" in tcp_ace["matches"]["ipv4"]
    assert tcp_ace["matches"]["tcp"]["destination-port"]["port"] == 443
    to_aces = acl[1]["aces"]["ace"]
    tcp_reply = next(item for item in to_aces if item["matches"]["ipv4"]["protocol"] == 6)
    assert "ietf-acldns:src-dnsname" in tcp_reply["matches"]["ipv4"]
    assert tcp_reply["matches"]["tcp"]["source-port"]["port"] == 443
    assert render_mud_json(doc).endswith("\n")


@pytest.mark.parametrize(
    ("mud_url", "last_update"),
    [
        ("ftp://example.invalid/mud.json", "2026-12-08T12:00:00+08:00"),
        ("http://example.invalid/mud.json", "2026-12-08T12:00:00+08:00"),
        ("https://example.invalid/mud.json", "not-a-time"),
        ("https://example.invalid/mud.json", "2026-12-08T12:00:00"),
    ],
)
def test_build_mud_rejects_invalid_metadata(mud_url: str, last_update: str) -> None:
    with pytest.raises(ValueError):
        build_mud_file(
            FW,
            [Endpoint("signal.auto.mydlink.com", 443, "https")],
            mud_url=mud_url,
            last_update=last_update,
        )


def test_validate_rejects_dangling_acl_reference() -> None:
    doc = sample_mud()
    doc["ietf-mud:mud"]["from-device-policy"]["access-lists"]["access-list"][0][
        "name"
    ] = "missing"
    with pytest.raises(ValueError, match="不存在"):
        validate_mud_structure(doc)


def test_validate_rejects_illegal_protocol() -> None:
    doc = sample_mud()
    ace = doc["ietf-access-control-list:acls"]["acl"][0]["aces"]["ace"][0]
    ace["matches"]["ipv4"]["protocol"] = 1
    with pytest.raises(ValueError, match="protocol"):
        validate_mud_structure(doc)


def test_validate_rejects_invalid_tcp_direction() -> None:
    doc = sample_mud()
    tcp = doc["ietf-access-control-list:acls"]["acl"][0]["aces"]["ace"][1][
        "matches"
    ]["tcp"]
    tcp["ietf-mud:direction-initiated"] = "sideways"
    with pytest.raises(ValueError, match="direction-initiated"):
        validate_mud_structure(doc)


def test_validate_rejects_direction_on_udp() -> None:
    doc = sample_mud()
    udp = doc["ietf-access-control-list:acls"]["acl"][0]["aces"]["ace"][0][
        "matches"
    ]["udp"]
    udp["ietf-mud:direction-initiated"] = "from-device"
    with pytest.raises(ValueError, match="只能用于 TCP"):
        validate_mud_structure(doc)


@pytest.mark.parametrize(
    "field",
    [
        "mud-url",
        "is-supported",
        "from-device-policy",
        "to-device-policy",
    ],
)
def test_validate_rejects_missing_required_mud_fields(field: str) -> None:
    doc = sample_mud()
    del doc["ietf-mud:mud"][field]
    with pytest.raises(ValueError):
        validate_mud_structure(doc)


@pytest.mark.parametrize(
    "field",
    ["name", "aces", "matches", "actions"],
)
def test_validate_rejects_missing_required_acl_fields(field: str) -> None:
    doc = sample_mud()
    if field == "name":
        del doc["ietf-access-control-list:acls"]["acl"][0]["name"]
    elif field == "aces":
        del doc["ietf-access-control-list:acls"]["acl"][0]["aces"]
    else:
        del doc["ietf-access-control-list:acls"]["acl"][0]["aces"]["ace"][0][field]
    with pytest.raises(ValueError):
        validate_mud_structure(doc)


def test_validate_rejects_missing_port_and_wrong_dns_direction() -> None:
    doc = sample_mud()
    to_ace = doc["ietf-access-control-list:acls"]["acl"][1]["aces"]["ace"][1]
    del to_ace["matches"]["tcp"]["source-port"]
    with pytest.raises(ValueError, match="source-port"):
        validate_mud_structure(doc)

    doc = sample_mud()
    to_ipv4 = doc["ietf-access-control-list:acls"]["acl"][1]["aces"]["ace"][1][
        "matches"
    ]["ipv4"]
    to_ipv4["ietf-acldns:dst-dnsname"] = to_ipv4.pop("ietf-acldns:src-dnsname")
    with pytest.raises(ValueError, match="错误方向"):
        validate_mud_structure(doc)


def test_validate_rejects_cache_validity_above_rfc_limit() -> None:
    doc = sample_mud()
    doc["ietf-mud:mud"]["cache-validity"] = 169
    with pytest.raises(ValueError, match="cache-validity"):
        validate_mud_structure(doc)


def test_dcs_golden_mud_still_valid() -> None:
    root = Path(__file__).resolve().parents[1]
    path = root / "materials/contracts/dcs-runtime/policy.mud.json"
    validate_mud_structure(json.loads(path.read_text(encoding="utf-8")))
