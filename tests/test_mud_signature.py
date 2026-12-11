from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path

import pytest

from src.mud import build_mud_file, render_mud_json
from src.mud_signature import (
    MudPolicyOrigin,
    assess_mud_trust,
    certificate_subject,
    extract_mudsigner_subject,
    verify_mud_signature,
)
from src.policy import Endpoint
from src.schema import Firmware

pytestmark = pytest.mark.skipif(
    shutil.which("openssl") is None, reason="需要 OpenSSL 生成受控签名测试链"
)

FW = Firmware(
    id="DCS-960L",
    vendor="D-Link",
    model="DCS-960L",
    version="1.07.102",
    sha256="a" * 64,
    source_url="https://example.invalid/fw.bin",
)
ASSESSED_AT = datetime(2026, 12, 10, 4, 0, tzinfo=timezone.utc)
MIN_CONFIG = """[req]
distinguished_name = dn
[dn]
"""


def _openssl(*args: str, env: dict[str, str]) -> subprocess.CompletedProcess[bytes]:
    result = subprocess.run(
        [shutil.which("openssl") or "openssl", *args],
        capture_output=True,
        env=env,
        check=False,
    )
    assert result.returncode == 0, result.stderr.decode("utf-8", errors="replace")
    return result


def _make_ca(root: Path, name: str, env: dict[str, str]) -> tuple[Path, Path]:
    key = root / f"{name}.key"
    cert = root / f"{name}.pem"
    _openssl(
        "req",
        "-config",
        str(root / "openssl.cnf"),
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-subj",
        f"/CN={name}",
        "-days",
        "2",
        "-keyout",
        str(key),
        "-out",
        str(cert),
        "-addext",
        "basicConstraints=critical,CA:TRUE",
        "-addext",
        "keyUsage=critical,keyCertSign,cRLSign",
        "-addext",
        "subjectKeyIdentifier=hash",
        env=env,
    )
    return key, cert


def _make_leaf(
    root: Path,
    name: str,
    ca_key: Path,
    ca_cert: Path,
    usage: str,
    env: dict[str, str],
    extra_extension: str = "",
) -> tuple[Path, Path]:
    key = root / f"{name}.key"
    csr = root / f"{name}.csr"
    cert = root / f"{name}.pem"
    ext = root / f"{name}.ext"
    ext.write_text(
        "basicConstraints=critical,CA:FALSE\n"
        f"keyUsage=critical,{usage}\n"
        "subjectKeyIdentifier=hash\n"
        "authorityKeyIdentifier=keyid,issuer\n"
        f"{extra_extension}",
        encoding="ascii",
    )
    _openssl(
        "req",
        "-config",
        str(root / "openssl.cnf"),
        "-new",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-subj",
        f"/CN={name}",
        "-keyout",
        str(key),
        "-out",
        str(csr),
        env=env,
    )
    _openssl(
        "x509",
        "-req",
        "-in",
        str(csr),
        "-CA",
        str(ca_cert),
        "-CAkey",
        str(ca_key),
        "-CAcreateserial",
        "-days",
        "1",
        "-out",
        str(cert),
        "-extfile",
        str(ext),
        env=env,
    )
    return key, cert


def _sign(
    root: Path,
    mud_bytes: bytes,
    key: Path,
    cert: Path,
    ca: Path,
    env: dict[str, str],
    *,
    econtent_type: str | None = "1.2.840.113549.1.9.16.1.41",
) -> Path:
    mud = root / "policy.mud.json"
    signature = root / "policy.mud.p7s"
    mud.write_bytes(mud_bytes)
    args = [
        "cms",
        "-sign",
        "-binary",
        "-in",
        str(mud),
        "-signer",
        str(cert),
        "-inkey",
        str(key),
        "-certfile",
        str(ca),
        "-outform",
        "DER",
        "-out",
        str(signature),
        "-md",
        "sha256",
    ]
    if econtent_type is not None:
        args.extend(["-econtent_type", econtent_type])
    _openssl(*args, env=env)
    return signature


@pytest.fixture()
def signed_mud(tmp_path: Path) -> dict[str, object]:
    config = tmp_path / "openssl.cnf"
    config.write_text(MIN_CONFIG, encoding="ascii")
    env = os.environ.copy()
    env["OPENSSL_CONF"] = str(config)
    ca_key, ca = _make_ca(tmp_path, "Trusted Root", env)
    _, wrong_ca = _make_ca(tmp_path, "Wrong Root", env)
    signer_key, signer = _make_leaf(tmp_path, "MUD Signer", ca_key, ca, "digitalSignature", env)
    other_key, other = _make_leaf(tmp_path, "Other Signer", ca_key, ca, "digitalSignature", env)
    no_ku_key, no_ku = _make_leaf(tmp_path, "No Signature KU", ca_key, ca, "keyEncipherment", env)
    _, subject_der = certificate_subject(signer)
    _, other_subject_der = certificate_subject(other)

    def device_cert(name: str, der: bytes, *, signed: bool = True) -> Path:
        extension = (
            "1.3.6.1.5.5.7.1.30="
            f"DER:{der.hex().upper()}\n"
        )
        if signed:
            _, cert = _make_leaf(
                tmp_path,
                name,
                ca_key,
                ca,
                "digitalSignature",
                env,
                extra_extension=extension,
            )
            return cert
        key = tmp_path / f"{name}.key"
        cert = tmp_path / f"{name}.pem"
        _openssl(
            "req",
            "-config",
            str(config),
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-subj",
            f"/CN={name}",
            "-days",
            "1",
            "-keyout",
            str(key),
            "-out",
            str(cert),
            "-addext",
            extension.strip(),
            env=env,
        )
        return cert

    device = device_cert("Bound Device", subject_der)
    wrong_device = device_cert("Wrong Device", other_subject_der)
    self_signed_device = device_cert("Self Signed Device", subject_der, signed=False)
    doc = build_mud_file(
        FW,
        [Endpoint("signal.auto.mydlink.com", 443, "https")],
        mud_url="https://example.invalid/mud/dcs.json",
        mud_signature_url="https://example.invalid/mud/dcs.p7s",
        last_update="2026-12-10T03:00:00Z",
    )
    mud_bytes = render_mud_json(doc).encode("utf-8")
    signature = _sign(tmp_path, mud_bytes, signer_key, signer, ca, env)
    (tmp_path / "wrong").mkdir()
    (tmp_path / "no-ku").mkdir()
    wrong_signature = _sign(tmp_path / "wrong", mud_bytes, other_key, other, ca, env)
    no_ku_signature = _sign(tmp_path / "no-ku", mud_bytes, no_ku_key, no_ku, ca, env)
    (tmp_path / "wrong-content").mkdir()
    wrong_content_signature = _sign(
        tmp_path / "wrong-content",
        mud_bytes,
        signer_key,
        signer,
        ca,
        env,
        econtent_type=None,
    )
    return {
        "root": tmp_path,
        "doc": doc,
        "mud_bytes": mud_bytes,
        "ca": ca,
        "signer_key": signer_key,
        "signer": signer,
        "wrong_ca": wrong_ca,
        "signature": signature,
        "wrong_signature": wrong_signature,
        "no_ku_signature": no_ku_signature,
        "wrong_content_signature": wrong_content_signature,
        "device": device,
        "wrong_device": wrong_device,
        "self_signed_device": self_signed_device,
    }


def test_signed_mud_verifies_chain_binding_and_lifecycle(signed_mud: dict[str, object]) -> None:
    report = assess_mud_trust(
        signed_mud["doc"],
        assessed_at=ASSESSED_AT,
        policy_origin=MudPolicyOrigin.MANUFACTURER_MUD,
        approval_status="approved",
        signature_path=signed_mud["signature"],
        trust_anchor_path=signed_mud["ca"],
        device_cert_path=signed_mud["device"],
        work_dir=signed_mud["root"],
    )
    assert report["signature"]["verified"]
    assert report["signature"]["trust_anchor_verified"]
    assert report["signature"]["key_usage_digital_signature"]
    assert report["signature"]["content_type"] == "1.2.840.113549.1.9.16.1.41"
    assert report["device_binding"]["verified"]
    assert report["device_binding"]["certificate_chain_verified"]
    assert report["lifecycle"]["fresh"]
    assert not report["lifecycle"]["refresh_due"]
    assert report["lifecycle"]["policy_expansion_allowed"]
    assert report["artifacts"]["mud_sha256"]
    assert report["artifacts"]["signature_sha256"]
    assert report["artifacts"]["trust_anchor_sha256"]
    assert report["artifacts"]["device_certificate_sha256"]
    assert report["may_expand_permissions"]
    assert extract_mudsigner_subject(signed_mud["device"])[0] == "CN=MUD Signer"


def test_tampered_mud_fails_detached_signature(signed_mud: dict[str, object]) -> None:
    tampered = signed_mud["mud_bytes"].replace(b"DCS-960L", b"DCS-XXXX")
    result = verify_mud_signature(
        tampered,
        signed_mud["signature"],
        signed_mud["ca"],
        work_dir=signed_mud["root"],
    )
    assert not result.verified
    assert "CMS" in result.reason


def test_wrong_trust_anchor_is_rejected(signed_mud: dict[str, object]) -> None:
    result = verify_mud_signature(
        signed_mud["mud_bytes"],
        signed_mud["signature"],
        signed_mud["wrong_ca"],
        work_dir=signed_mud["root"],
    )
    assert not result.verified
    assert not result.trust_anchor_verified


def test_missing_digital_signature_key_usage_is_rejected(
    signed_mud: dict[str, object],
) -> None:
    result = verify_mud_signature(
        signed_mud["mud_bytes"],
        signed_mud["no_ku_signature"],
        signed_mud["ca"],
        work_dir=signed_mud["root"],
    )
    assert not result.verified
    assert result.trust_anchor_verified
    assert not result.key_usage_ok


def test_cms_content_type_must_be_id_ct_mud(
    signed_mud: dict[str, object],
) -> None:
    result = verify_mud_signature(
        signed_mud["mud_bytes"],
        signed_mud["wrong_content_signature"],
        signed_mud["ca"],
        work_dir=signed_mud["root"],
    )
    assert not result.verified
    assert result.content_type == "1.2.840.113549.1.7.1"
    assert "RFC 8520" in result.reason


def test_wrong_id_pe_mudsigner_binding_is_rejected(
    signed_mud: dict[str, object],
) -> None:
    report = assess_mud_trust(
        signed_mud["doc"],
        assessed_at=ASSESSED_AT,
        policy_origin=MudPolicyOrigin.MANUFACTURER_MUD,
        approval_status="approved",
        signature_path=signed_mud["wrong_signature"],
        trust_anchor_path=signed_mud["ca"],
        device_cert_path=signed_mud["device"],
        work_dir=signed_mud["root"],
    )
    assert not report["signature"]["signer_binding_verified"]
    assert not report["device_binding"]["verified"]
    assert not report["may_expand_permissions"]


def test_self_signed_device_certificate_does_not_bind(
    signed_mud: dict[str, object],
) -> None:
    report = assess_mud_trust(
        signed_mud["doc"],
        assessed_at=ASSESSED_AT,
        policy_origin=MudPolicyOrigin.MANUFACTURER_MUD,
        approval_status="approved",
        signature_path=signed_mud["signature"],
        trust_anchor_path=signed_mud["ca"],
        device_cert_path=signed_mud["self_signed_device"],
        work_dir=signed_mud["root"],
    )
    assert report["signature"]["verified"]
    assert not report["device_binding"]["certificate_chain_verified"]
    assert not report["device_binding"]["verified"]
    assert not report["may_expand_permissions"]


def test_caller_asserted_subject_does_not_bind(
    signed_mud: dict[str, object],
) -> None:
    report = assess_mud_trust(
        signed_mud["doc"],
        assessed_at=ASSESSED_AT,
        policy_origin=MudPolicyOrigin.MANUFACTURER_MUD,
        approval_status="approved",
        signature_path=signed_mud["signature"],
        trust_anchor_path=signed_mud["ca"],
        expected_signer_subject="CN=MUD Signer",
        work_dir=signed_mud["root"],
    )
    assert report["signature"]["verified"]
    assert report["device_binding"]["method"] == "caller-asserted-subject-untrusted"
    assert not report["device_binding"]["verified"]
    assert not report["may_expand_permissions"]


def test_expired_cache_validity_blocks_expansion(signed_mud: dict[str, object]) -> None:
    report = assess_mud_trust(
        signed_mud["doc"],
        assessed_at=datetime(2026, 12, 13, 4, 0, tzinfo=timezone.utc),
        policy_origin=MudPolicyOrigin.MANUFACTURER_MUD,
        approval_status="approved",
        signature_path=signed_mud["signature"],
        trust_anchor_path=signed_mud["ca"],
        device_cert_path=signed_mud["device"],
        work_dir=signed_mud["root"],
    )
    assert report["lifecycle"]["status"] == "refresh-due"
    assert report["lifecycle"]["refresh_due"]
    assert not report["lifecycle"]["policy_expansion_allowed"]
    assert not report["may_expand_permissions"]


def test_unsigned_observed_policy_never_expands_automatically(
    signed_mud: dict[str, object],
) -> None:
    report = assess_mud_trust(
        signed_mud["doc"],
        assessed_at=ASSESSED_AT,
        policy_origin=MudPolicyOrigin.OBSERVED_RECOMMENDATION,
        approval_status="approved",
    )
    assert report["origin"] == "observed-recommendation"
    assert not report["signature"]["verified"]
    assert not report["may_expand_permissions"]


def test_organization_policy_refresh_due_blocks_expansion(
    signed_mud: dict[str, object],
) -> None:
    report = assess_mud_trust(
        signed_mud["doc"],
        assessed_at=datetime(2026, 12, 13, 4, 0, tzinfo=timezone.utc),
        policy_origin=MudPolicyOrigin.ORGANIZATION_POLICY,
        approval_status="approved",
    )
    assert report["lifecycle"]["refresh_due"]
    assert not report["lifecycle"]["policy_expansion_allowed"]
    assert not report["may_expand_permissions"]


def test_raw_mud_bytes_are_verified_without_reserialization(
    signed_mud: dict[str, object],
) -> None:
    root = signed_mud["root"]
    raw_bytes = json.dumps(
        signed_mud["doc"],
        ensure_ascii=False,
        indent=4,
        sort_keys=False,
    ).encode("utf-8")
    assert raw_bytes != signed_mud["mud_bytes"]
    env = os.environ.copy()
    env["OPENSSL_CONF"] = str(root / "openssl.cnf")
    raw_signature = _sign(
        root,
        raw_bytes,
        signed_mud["signer_key"],
        signed_mud["signer"],
        signed_mud["ca"],
        env,
    )
    report = assess_mud_trust(
        signed_mud["doc"],
        assessed_at=ASSESSED_AT,
        policy_origin=MudPolicyOrigin.MANUFACTURER_MUD,
        approval_status="approved",
        signature_path=raw_signature,
        trust_anchor_path=signed_mud["ca"],
        device_cert_path=signed_mud["device"],
        mud_bytes=raw_bytes,
        work_dir=root,
    )
    assert report["signature"]["verified"]
    assert report["artifacts"]["mud_sha256"] == hashlib.sha256(raw_bytes).hexdigest()
    assert report["artifacts"]["mud_source"] == "raw-bytes"


def test_mud_signature_uri_must_be_https() -> None:
    with pytest.raises(ValueError, match="HTTPS"):
        build_mud_file(
            FW,
            [Endpoint("signal.auto.mydlink.com", 443, "https")],
            mud_url="https://example.invalid/mud/dcs.json",
            mud_signature_url="http://example.invalid/mud/dcs.p7s",
            last_update="2026-12-10T03:00:00Z",
        )
