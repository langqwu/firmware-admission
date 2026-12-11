from __future__ import annotations

import pytest

from src.identity_guard import IdentityClaim, assess_identity_claims


def test_identity_claims_are_verified_only_with_trusted_anchor() -> None:
    result = assess_identity_claims(
        [
            IdentityClaim("model", "DCS-960L", "mud"),
            IdentityClaim("model", "DCS-960L", "dhcp"),
            IdentityClaim(
                "mud_url",
                "https://vendor.example/mud/dcs.json",
                "mud",
                trusted=True,
            ),
            IdentityClaim(
                "signer_subject",
                "CN=Vendor MUD Signer",
                "device-cert",
                trusted=True,
            ),
        ]
    )
    assert result.status == "verified"
    assert result.identity_conflict is False
    assert result.normal_access_allowed is True


def test_conflicting_model_or_vendor_is_quarantined() -> None:
    result = assess_identity_claims(
        [
            IdentityClaim("vendor", "D-Link", "mud"),
            IdentityClaim("vendor", "TP-Link", "dhcp"),
            IdentityClaim(
                "mud_url",
                "https://vendor.example/mud/dcs.json",
                "mud",
                trusted=True,
            ),
        ]
    )
    assert result.status == "quarantine"
    assert result.identity_conflict is True
    assert result.normal_access_allowed is False
    assert set(result.conflicts["vendor"]) == {"d-link", "tp-link"}


def test_signer_subject_spoof_is_quarantined() -> None:
    result = assess_identity_claims(
        [
            IdentityClaim(
                "signer_subject",
                "CN=Vendor MUD Signer",
                "device-cert",
                trusted=True,
            ),
            IdentityClaim(
                "signer_subject",
                "CN=Attacker Signer",
                "http-api",
            ),
        ]
    )
    assert result.identity_conflict is True
    assert result.status == "quarantine"


def test_consistent_claims_without_trusted_anchor_only_monitor() -> None:
    result = assess_identity_claims(
        [
            IdentityClaim("model", "DCS-960L", "dhcp"),
            IdentityClaim("firmware", "1.07.102", "lldp"),
        ]
    )
    assert result.status == "monitor"
    assert result.normal_access_allowed is False
    assert result.trusted_anchor_present is False


def test_invalid_or_plain_http_mud_url_is_rejected() -> None:
    with pytest.raises(ValueError, match="HTTPS"):
        assess_identity_claims(
            [
                IdentityClaim(
                    "mud_url",
                    "http://vendor.example/mud/dcs.json",
                    "mud",
                    trusted=True,
                )
            ]
        )
