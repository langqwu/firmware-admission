from __future__ import annotations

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


def test_build_mud_contains_tcp_and_udp_bidirectional_rules() -> None:
    doc = build_mud_file(
        FW,
        [
            Endpoint("signal.auto.mydlink.com", 443, "https"),
            Endpoint("ntp1.dlink.com", 123, "udp"),
        ],
        mud_url="https://example.invalid/mud/dcs.json",
        last_update="2026-12-08T12:00:00+08:00",
    )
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
        ("https://example.invalid/mud.json", "not-a-time"),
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
    doc = build_mud_file(
        FW,
        [Endpoint("signal.auto.mydlink.com", 443, "https")],
        mud_url="https://example.invalid/mud/dcs.json",
        last_update="2026-12-08T12:00:00+08:00",
    )
    doc["ietf-mud:mud"]["from-device-policy"]["access-lists"]["access-list"][0][
        "name"
    ] = "missing"
    with pytest.raises(ValueError):
        validate_mud_structure(doc)
