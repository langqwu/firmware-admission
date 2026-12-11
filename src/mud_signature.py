"""RFC 8520 MUD 签名、设备绑定、生命周期与策略来源校验。"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Iterable

from src.mud import render_mud_json, validate_mud_structure

__all__ = [
    "MudPolicyOrigin",
    "MudSignatureResult",
    "MudTrustError",
    "assess_mud_trust",
    "certificate_subject",
    "extract_mudsigner_subject",
    "validate_mud_lifecycle",
    "verify_mud_signature",
]

_MUD_SIGNER_OID = "1.3.6.1.5.5.7.1.30"
_MUD_CONTENT_TYPE_OID = "1.2.840.113549.1.9.16.1.41"
_NAME_LABELS = {
    "2.5.4.3": "CN",
    "2.5.4.5": "serialNumber",
    "2.5.4.6": "C",
    "2.5.4.7": "L",
    "2.5.4.8": "ST",
    "2.5.4.10": "O",
    "2.5.4.11": "OU",
    "0.9.2342.19200300.100.1.25": "DC",
}
_TEXT_TAGS = {0x0C, 0x13, 0x14, 0x16, 0x1E}


class MudTrustError(ValueError):
    """MUD 签名或溯源信息不可用。"""


class MudPolicyOrigin(str, Enum):
    """策略来源。"""

    MANUFACTURER_MUD = "manufacturer-mud"
    ORGANIZATION_POLICY = "organization-policy"
    OBSERVED_RECOMMENDATION = "observed-recommendation"


@dataclass(frozen=True)
class _Tlv:
    tag: int
    start: int
    content_start: int
    content_end: int
    end: int
    data: bytes

    @property
    def value(self) -> bytes:
        return self.data[self.content_start : self.content_end]

    @property
    def encoded(self) -> bytes:
        return self.data[self.start : self.end]


@dataclass(frozen=True)
class MudSignatureResult:
    """一次 detached CMS 验证结果。"""

    verified: bool
    trust_anchor_verified: bool
    key_usage_ok: bool
    binding_verified: bool
    signer_subject: str
    signer_subject_der: bytes
    signer_issuer: str
    content_type: str
    reason: str

    def public_dict(self) -> dict[str, Any]:
        return {
            "verified": self.verified,
            "trust_anchor_verified": self.trust_anchor_verified,
            "key_usage_digital_signature": self.key_usage_ok,
            "signer_binding_verified": self.binding_verified,
            "signer_subject": self.signer_subject,
            "signer_issuer": self.signer_issuer,
            "content_type": self.content_type,
            "reason": self.reason,
        }


def _read_tlv(data: bytes, offset: int) -> _Tlv:
    if offset >= len(data):
        raise MudTrustError("DER 数据提前结束")
    start = offset
    tag = data[offset]
    offset += 1
    if offset >= len(data):
        raise MudTrustError("DER 长度字段缺失")
    first = data[offset]
    offset += 1
    if first & 0x80:
        count = first & 0x7F
        if count == 0 or count > 4 or offset + count > len(data):
            raise MudTrustError("DER 长度字段非法")
        length = int.from_bytes(data[offset : offset + count], "big")
        offset += count
    else:
        length = first
    end = offset + length
    if end > len(data):
        raise MudTrustError("DER 内容超出边界")
    return _Tlv(tag, start, offset, end, end, data)


def _children(node: _Tlv) -> list[_Tlv]:
    items: list[_Tlv] = []
    offset = node.content_start
    while offset < node.content_end:
        child = _read_tlv(node.data, offset)
        if child.end > node.content_end:
            raise MudTrustError("子 DER 节点越过父边界")
        items.append(child)
        offset = child.end
    return items


def _oid(value: bytes) -> str:
    if not value:
        raise MudTrustError("OID 为空")
    first = value[0]
    parts = [min(first // 40, 2), first - min(first // 40, 2) * 40]
    number = 0
    for item in value[1:]:
        number = (number << 7) | (item & 0x7F)
        if not item & 0x80:
            parts.append(number)
            number = 0
    if value[-1] & 0x80:
        raise MudTrustError("OID 编码未结束")
    return ".".join(str(part) for part in parts)


def _decode_text(node: _Tlv) -> str:
    if node.tag not in _TEXT_TAGS:
        raise MudTrustError(f"不支持的 DN 字符串类型: {node.tag:#x}")
    if node.tag == 0x1E:
        return node.value.decode("utf-16-be")
    if node.tag == 0x14:
        return node.value.decode("latin-1")
    return node.value.decode("utf-8")


def _name_entries(name: _Tlv) -> tuple[tuple[str, str], ...]:
    if name.tag != 0x30:
        raise MudTrustError("X.501 Name 必须是 SEQUENCE")
    entries: list[tuple[str, str]] = []
    for rdn in _children(name):
        if rdn.tag != 0x31:
            raise MudTrustError("X.501 RDN 必须是 SET")
        for attribute in _children(rdn):
            if attribute.tag != 0x30:
                raise MudTrustError("X.501 AttributeTypeAndValue 必须是 SEQUENCE")
            parts = _children(attribute)
            if len(parts) != 2 or parts[0].tag != 0x06:
                raise MudTrustError("X.501 AttributeTypeAndValue 结构非法")
            entries.append((_oid(parts[0].value), _decode_text(parts[1])))
    return tuple(entries)


def _name_text(entries: Iterable[tuple[str, str]]) -> str:
    rendered = []
    for oid, value in entries:
        label = _NAME_LABELS.get(oid, oid)
        rendered.append(f"{label}={value}")
    return ",".join(reversed(rendered))


def _find_extension(node: _Tlv, target_oid: str) -> _Tlv | None:
    if node.tag not in {0x30, 0x31, 0xA0, 0xA3}:
        return None
    try:
        children = _children(node)
    except MudTrustError:
        return None
    if node.tag == 0x30 and children and children[0].tag == 0x06:
        if _oid(children[0].value) == target_oid:
            values = [item for item in children[1:] if item.tag == 0x04]
            if len(values) != 1:
                raise MudTrustError(f"扩展 {target_oid} 缺少唯一 OCTET STRING")
            return values[0]
    for child in children:
        found = _find_extension(child, target_oid)
        if found is not None:
            return found
    return None


def _certificate_der(path: str | Path) -> bytes:
    source = Path(path)
    if not source.is_file():
        raise MudTrustError(f"证书不存在: {source}")
    result = _openssl(["x509", "-in", str(source), "-outform", "DER"])
    return result


def _certificate_fields(path: str | Path) -> tuple[bytes, _Tlv, _Tlv]:
    data = _certificate_der(path)
    certificate = _read_tlv(data, 0)
    if certificate.tag != 0x30 or certificate.end != len(data):
        raise MudTrustError("X.509 证书根节点非法")
    top = _children(certificate)
    if len(top) < 1:
        raise MudTrustError("X.509 证书缺少 TBSCertificate")
    tbs = top[0]
    fields = _children(tbs)
    offset = 1 if fields and fields[0].tag == 0xA0 else 0
    if len(fields) < offset + 5:
        raise MudTrustError("X.509 TBSCertificate 字段不完整")
    subject = fields[offset + 4]
    issuer = fields[offset + 2]
    return data, subject, issuer


def certificate_subject(path: str | Path) -> tuple[str, bytes]:
    """返回证书 subject 的 RFC 4514 风格文本与精确 DER。"""
    _, subject, _ = _certificate_fields(path)
    return _name_text(_name_entries(subject)), subject.encoded


def extract_mudsigner_subject(path: str | Path) -> tuple[str, bytes]:
    """从设备证书的 id-pe-mudsigner 扩展提取签名证书 subject。"""
    data, _, _ = _certificate_fields(path)
    extension = _find_extension(_read_tlv(data, 0), _MUD_SIGNER_OID)
    if extension is None:
        raise MudTrustError("设备证书缺少 id-pe-mudsigner 扩展")
    name = _read_tlv(extension.value, 0)
    if name.end != len(extension.value):
        raise MudTrustError("id-pe-mudsigner 扩展包含额外 DER 数据")
    return _name_text(_name_entries(name)), name.encoded


def _openssl_config() -> str | None:
    current = os.environ.get("OPENSSL_CONF")
    if current and Path(current).is_file():
        return current
    executable = shutil.which("openssl")
    if not executable:
        return None
    candidates = [
        Path(executable).resolve().parents[1] / "ssl" / "openssl.cnf",
        Path(executable).resolve().parent / "openssl.cnf",
    ]
    return str(next((item for item in candidates if item.is_file()), "")) or None


def _openssl(
    args: list[str],
    *,
    timeout: int = 30,
    include_stderr: bool = False,
) -> bytes:
    executable = shutil.which("openssl")
    if not executable:
        raise MudTrustError("系统未找到 openssl")
    env = os.environ.copy()
    config = _openssl_config()
    if config:
        env["OPENSSL_CONF"] = config
    try:
        result = subprocess.run(
            [executable, *args],
            capture_output=True,
            timeout=timeout,
            env=env,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise MudTrustError(f"openssl 执行失败: {exc}") from exc
    if result.returncode != 0:
        detail = result.stderr.decode("utf-8", errors="replace").strip()
        raise MudTrustError(detail or f"openssl 返回 {result.returncode}")
    return result.stdout + (result.stderr if include_stderr else b"")


def _file_sha256(path: str | Path | None) -> str | None:
    if path is None:
        return None
    source = Path(path)
    return hashlib.sha256(source.read_bytes()).hexdigest() if source.is_file() else None


def _cms_content_type(signature: Path, inform: str) -> str:
    text = _openssl(
        [
            "cms",
            "-cmsout",
            "-print",
            "-inform",
            inform,
            "-in",
            str(signature),
        ],
        include_stderr=True,
    ).decode("utf-8", errors="replace")
    match = re.search(r"eContentType:\s*[^\n]*\(([0-9.]+)\)", text)
    return match.group(1) if match else ""


def _key_usage_allows_signature(path: Path) -> bool:
    text = _openssl(["x509", "-in", str(path), "-noout", "-text"]).decode(
        "utf-8", errors="replace"
    )
    match = re.search(
        r"X509v3 Key Usage:[^\n]*\n(?P<body>(?:\s{4,}[^\n]*\n?)+)", text
    )
    return bool(match and "Digital Signature" in match.group("body"))


def _certificate_chain_verified(cert_path: str | Path, anchor_path: str | Path) -> bool:
    try:
        _openssl(
            [
                "verify",
                "-CAfile",
                str(anchor_path),
                "-purpose",
                "any",
                str(cert_path),
            ]
        )
    except MudTrustError:
        return False
    return True


def verify_mud_signature(
    mud_bytes: bytes,
    signature_path: str | Path,
    trust_anchor_path: str | Path,
    *,
    expected_signer_der: bytes | None = None,
    expected_signer_subject: str | None = None,
    work_dir: str | Path | None = None,
) -> MudSignatureResult:
    """验证 RFC 8520 detached CMS、trust anchor、Key Usage 与签名者绑定。"""
    signature = Path(signature_path)
    anchor = Path(trust_anchor_path)
    if not signature.is_file() or not anchor.is_file():
        raise MudTrustError("MUD 签名文件或 trust anchor 不存在")
    root = Path(work_dir) if work_dir else None
    with tempfile.TemporaryDirectory(prefix="mud-signature-", dir=root) as raw:
        temp = Path(raw)
        mud_file = temp / "policy.mud.json"
        content_file = temp / "verified.mud.json"
        signer_pem = temp / "signer.pem"
        mud_file.write_bytes(mud_bytes)
        inform = "PEM" if signature.read_bytes().lstrip().startswith(b"-----") else "DER"
        try:
            content_type = _cms_content_type(signature, inform)
        except MudTrustError as exc:
            return MudSignatureResult(
                False,
                False,
                False,
                False,
                "",
                b"",
                "",
                "",
                f"CMS 内容类型检查失败: {exc}",
            )
        if content_type != _MUD_CONTENT_TYPE_OID:
            return MudSignatureResult(
                False,
                False,
                False,
                False,
                "",
                b"",
                "",
                content_type,
                f"CMS eContentType={content_type or 'unknown'}，"
                f"RFC 8520 要求 {_MUD_CONTENT_TYPE_OID}",
            )
        try:
            _openssl(
                [
                    "cms",
                    "-verify",
                    "-binary",
                    "-inform",
                    inform,
                    "-in",
                    str(signature),
                    "-content",
                    str(mud_file),
                    "-CAfile",
                    str(anchor),
                    "-purpose",
                    "any",
                    "-signer",
                    str(signer_pem),
                    "-out",
                    str(content_file),
                ]
            )
        except MudTrustError as exc:
            return MudSignatureResult(
                False,
                False,
                False,
                False,
                "",
                b"",
                "",
                content_type,
                f"CMS 验证失败: {exc}",
            )
        if content_file.read_bytes() != mud_bytes:
            raise MudTrustError("CMS 输出的内容与待验证 MUD 不一致")
        subject, subject_der = certificate_subject(signer_pem)
        _, _, issuer_node = _certificate_fields(signer_pem)
        issuer = _name_text(_name_entries(issuer_node))
        key_usage_ok = _key_usage_allows_signature(signer_pem)
        binding_requested = (
            expected_signer_der is not None or expected_signer_subject is not None
        )
        binding_ok = False
        if expected_signer_der is not None:
            binding_ok = expected_signer_der == subject_der
        reasons = []
        if not key_usage_ok:
            reasons.append("签名证书缺少 digitalSignature Key Usage")
        if binding_requested and not binding_ok:
            reasons.append("签名证书 subject 与 id-pe-mudsigner 不一致")
        elif not binding_requested:
            reasons.append("签名有效，但未提供设备身份绑定")
        else:
            reasons.append("签名、信任链和绑定有效")
        return MudSignatureResult(
            key_usage_ok,
            True,
            key_usage_ok,
            binding_ok,
            subject,
            subject_der,
            issuer,
            content_type,
            "；".join(reasons),
        )


def _parse_time(value: Any, field: str) -> datetime:
    if not isinstance(value, str):
        raise MudTrustError(f"{field} 必须是 ISO 8601 时间")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise MudTrustError(f"{field} 必须是 ISO 8601 时间") from None
    if parsed.tzinfo is None:
        raise MudTrustError(f"{field} 必须包含时区")
    return parsed.astimezone(timezone.utc)


def validate_mud_lifecycle(
    document: dict[str, Any],
    *,
    assessed_at: datetime,
    future_skew_minutes: int = 5,
) -> dict[str, Any]:
    """校验 last-update/cache-validity 是否能被当前时间接受。"""
    mud = document.get("ietf-mud:mud")
    if not isinstance(mud, dict):
        raise MudTrustError("MUD 根字段缺失")
    if assessed_at.tzinfo is None:
        raise MudTrustError("assessed_at 必须包含时区")
    assessed = assessed_at.astimezone(timezone.utc)
    last_update = _parse_time(mud.get("last-update"), "last-update")
    cache_hours = mud.get("cache-validity", 48)
    if isinstance(cache_hours, bool) or not isinstance(cache_hours, int):
        raise MudTrustError("cache-validity 必须是整数")
    valid_until = last_update + timedelta(hours=cache_hours)
    future_limit = assessed + timedelta(minutes=future_skew_minutes)
    if last_update > future_limit:
        return {
            "status": "future-dated",
            "fresh": False,
            "refresh_due": False,
            "policy_expansion_allowed": False,
            "reason": "last-update 晚于评估时间允许的时钟偏差",
            "last_update": last_update.isoformat(),
            "cache_validity_hours": cache_hours,
            "valid_until": valid_until.isoformat(),
        }
    fresh = assessed <= valid_until
    return {
        "status": "fresh" if fresh else "refresh-due",
        "fresh": fresh,
        "refresh_due": not fresh,
        "policy_expansion_allowed": fresh,
        "reason": (
            "MUD 仍在缓存有效期"
            if fresh
            else "MUD 已到刷新时间；按项目更严格的扩张门禁暂停新增权限"
        ),
        "last_update": last_update.isoformat(),
        "cache_validity_hours": cache_hours,
        "valid_until": valid_until.isoformat(),
    }


def _binding(
    device_cert_path: str | Path | None,
    expected_signer_subject: str | None,
    trust_anchor_path: str | Path | None,
) -> tuple[bool, bool, str, bytes | None, str, str]:
    if device_cert_path is not None:
        subject, subject_der = extract_mudsigner_subject(device_cert_path)
        chain_ok = bool(
            trust_anchor_path is not None
            and _certificate_chain_verified(device_cert_path, trust_anchor_path)
        )
        expected_ok = (
            expected_signer_subject is None
            or expected_signer_subject.strip() == subject
        )
        reason = ""
        if not chain_ok:
            reason = "设备证书未通过 trust anchor 校验"
        elif not expected_ok:
            reason = "设备证书 id-pe-mudsigner 与调用方预期值不一致"
        return (
            True,
            bool(chain_ok and expected_ok),
            subject,
            subject_der,
            "x509-id-pe-mudsigner-chain",
            reason,
        )
    if expected_signer_subject is not None:
        return (
            True,
            False,
            expected_signer_subject.strip(),
            None,
            "caller-asserted-subject-untrusted",
            "调用方自报 subject 不能作为设备身份绑定",
        )
    return False, False, "", None, "none", "未提供可信设备证书"


def assess_mud_trust(
    document: dict[str, Any],
    *,
    assessed_at: datetime,
    policy_origin: MudPolicyOrigin | str = MudPolicyOrigin.OBSERVED_RECOMMENDATION,
    approval_status: str = "pending",
    signature_path: str | Path | None = None,
    trust_anchor_path: str | Path | None = None,
    device_cert_path: str | Path | None = None,
    expected_signer_subject: str | None = None,
    mud_bytes: bytes | None = None,
    work_dir: str | Path | None = None,
) -> dict[str, Any]:
    """生成可写入契约包的 MUD 来源、绑定、生命周期和扩张许可报告。"""
    validate_mud_structure(document)
    try:
        origin = MudPolicyOrigin(policy_origin)
    except ValueError:
        raise MudTrustError(f"未知 policy_origin: {policy_origin}") from None
    if approval_status not in {"pending", "approved", "rejected"}:
        raise MudTrustError("approval_status 必须是 pending/approved/rejected")
    lifecycle = validate_mud_lifecycle(document, assessed_at=assessed_at)
    canonical_mud_bytes = render_mud_json(document).encode("utf-8")
    if mud_bytes is None:
        effective_mud_bytes = canonical_mud_bytes
        mud_source = "canonical-json"
    else:
        if not mud_bytes:
            raise MudTrustError("mud_bytes 不能为空")
        try:
            raw_document = json.loads(mud_bytes)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise MudTrustError(f"mud_bytes 不是有效 UTF-8 JSON: {exc}") from None
        if raw_document != document:
            raise MudTrustError("mud_bytes 与已解析 MUD 语义不一致")
        effective_mud_bytes = mud_bytes
        mud_source = "raw-bytes"
    (
        binding_required,
        binding_chain_verified,
        binding_subject,
        binding_der,
        binding_method,
        binding_reason,
    ) = _binding(
        device_cert_path,
        expected_signer_subject,
        trust_anchor_path,
    )
    signature = MudSignatureResult(
        False, False, False, False, "", b"", "", "", "未提供 MUD CMS 签名"
    )
    if signature_path is not None:
        if trust_anchor_path is None:
            signature = MudSignatureResult(
                False,
                False,
                False,
                False,
                "",
                b"",
                "",
                "",
                "提供签名时缺少 trust anchor",
            )
        else:
            mud = document["ietf-mud:mud"]
            if not mud.get("mud-signature"):
                raise MudTrustError("MUD 未声明 mud-signature URI")
            signature = verify_mud_signature(
                effective_mud_bytes,
                signature_path,
                trust_anchor_path,
                expected_signer_der=binding_der,
                expected_signer_subject=(
                    binding_subject if binding_der is None else None
                ),
                work_dir=work_dir,
            )
    trusted = (
        signature.verified
        and signature.trust_anchor_verified
        and signature.key_usage_ok
    )
    bound = bool(
        trusted
        and binding_required
        and binding_chain_verified
        and signature.binding_verified
    )
    approved = approval_status == "approved"
    may_expand = False
    reasons = []
    if origin is MudPolicyOrigin.MANUFACTURER_MUD:
        may_expand = bool(
            trusted
            and bound
            and lifecycle["policy_expansion_allowed"]
            and approved
        )
        reasons.append("厂商 MUD 需要有效签名、设备绑定、生命周期与人工批准")
    elif origin is MudPolicyOrigin.ORGANIZATION_POLICY:
        may_expand = bool(
            approved and lifecycle["policy_expansion_allowed"]
        )
        reasons.append(
            "组织策略必须同时满足人工批准和 MUD 生命周期刷新门禁"
        )
    else:
        reasons.append(
            "项目观测推荐策略即使人工批准也只用于准入决策，"
            "MUD 仍保持推荐性质，不能自动扩张权限"
        )
    if not trusted:
        reasons.append(signature.reason)
    if not lifecycle["policy_expansion_allowed"]:
        reasons.append(lifecycle["reason"])
    if binding_reason:
        reasons.append(binding_reason)
    if not approved:
        reasons.append("approval_status 不是 approved")
    mud = document["ietf-mud:mud"]
    return {
        "schema": "admission.policy-provenance/1",
        "origin": origin.value,
        "approval_status": approval_status,
        "may_expand_permissions": may_expand,
        "signature": signature.public_dict(),
        "device_binding": {
            "requested": binding_required,
            "verified": bound,
            "mudsigner_subject": binding_subject,
            "method": binding_method,
            "certificate_chain_verified": binding_chain_verified,
        },
        "lifecycle": lifecycle,
        "artifacts": {
            "mud_url": mud.get("mud-url"),
            "mud_sha256": hashlib.sha256(effective_mud_bytes).hexdigest(),
            "mud_canonical_sha256": hashlib.sha256(
                canonical_mud_bytes
            ).hexdigest(),
            "mud_source": mud_source,
            "signature_sha256": _file_sha256(signature_path),
            "trust_anchor_sha256": _file_sha256(trust_anchor_path),
            "device_certificate_sha256": _file_sha256(device_cert_path),
        },
        "reasons": reasons,
    }

