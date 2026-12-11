"""准入契约包生成：证据、决定、策略、MUD、回滚与哈希清单。"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import sys
import tempfile
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable, Sequence

from src.exposure import assess_exposure, load_checks
from src.mud import build_mud_file, render_mud_json
from src.mud_signature import MudPolicyOrigin, assess_mud_trust
from src.outcomes import load_outcomes
from src.policy import Endpoint, build_policy, endpoints_from_evidence
from src.report import decision_from_exposure
from src.schema import Decision, Evidence, Firmware, Policy, Verdict

__all__ = [
    "ContractPackage",
    "build_admission",
    "main",
    "verify_manifest",
    "write_contract_package",
]

_APPROVAL_STATES = {"pending", "approved", "rejected"}
_CONTRACT_FILES = frozenset(
    {
        "admission.json",
        "evidence.json",
        "policy.acl.json",
        "policy.mud.json",
        "policy.provenance.json",
        "rollback.json",
    }
)
_MANIFEST_LINE = re.compile(r"^([0-9a-f]{64})  ([A-Za-z0-9._-]+)$")
_ACL_RULE = re.compile(
    r"^(?P<action>permit|deny)\s+(?:tcp|udp)\s+any\s+"
    r"(?:host|vendor-group|asn)\s+\S+\s+eq\s+(?P<port>\d{1,5})"
    r"(?:\s+#.*)?$",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class ContractPackage:
    """一次契约导出结果。"""

    out_dir: Path
    files: list[str]
    manifest: dict[str, str]


def _json_bytes(value: Any) -> bytes:
    text = json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    return text.encode("utf-8")


def _single_link_regular_file(path: Path) -> bool:
    """发布包只接受未建立额外硬链接的普通文件。"""
    try:
        info = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISREG(info.st_mode) and info.st_nlink == 1


def _is_redirecting_directory(path: Path) -> bool:
    """识别 symlink 和 Windows junction，避免经重解析点写出目录。"""
    if path.is_symlink():
        return True
    is_junction = getattr(path, "is_junction", None)
    return bool(is_junction and is_junction())


def _atomic_write(path: Path, content: bytes) -> None:
    """同目录写入临时文件后原子替换，避免跟随已有硬链接覆盖外部文件。"""
    fd, temp_name = tempfile.mkstemp(
        prefix=f".{path.name}.",
        suffix=".tmp",
        dir=path.parent,
    )
    temp_path = Path(temp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_path, path)
    except BaseException:
        try:
            temp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _parse_time(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("generated_at 必须包含时区")
    return parsed


def _evidence_payload(item: Evidence) -> dict[str, Any]:
    return {
        "id": item.id,
        "firmware_id": item.firmware_id,
        "check_code": item.check_code,
        "level": item.level.value,
        "confidence": item.confidence,
        "raw_ref": item.raw_ref,
        "detail": item.detail,
    }


def _contract_id(firmware: Firmware, scenario: str, generated_at: str) -> str:
    seed = f"{firmware.sha256}|{scenario}|{generated_at}|{firmware.version}"
    return "ADM-" + hashlib.sha256(seed.encode("utf-8")).hexdigest()[:12].upper()


def _validate_firmware(firmware: Firmware) -> None:
    if len(firmware.sha256) != 64:
        raise ValueError("firmware.sha256 必须是 64 位 SHA-256")
    try:
        int(firmware.sha256, 16)
    except ValueError:
        raise ValueError("firmware.sha256 必须是十六进制") from None


def _rule_expands_permissions(rule: str) -> bool:
    if not isinstance(rule, str) or not rule.strip():
        raise ValueError("无法解析策略规则：规则必须是非空字符串")
    text = rule.strip()
    if text.startswith("{"):
        try:
            payload = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ValueError(f"无法解析策略规则 JSON: {exc.msg}") from None
        if not isinstance(payload, dict):
            raise ValueError("无法解析策略规则：JSON 必须是对象")
        keys = set(payload)
        if keys not in ({"allow"}, {"deny"}):
            raise ValueError("无法解析策略规则：JSON 必须且只能包含 allow 或 deny")
        key = next(iter(keys))
        if not isinstance(payload[key], dict):
            raise ValueError(f"无法解析策略规则：{key} 必须是对象")
        return key == "allow"
    match = _ACL_RULE.fullmatch(text)
    if match is None:
        raise ValueError(f"无法解析策略规则: {rule!r}")
    port = int(match.group("port"))
    if not 1 <= port <= 65535:
        raise ValueError(f"策略规则端口越界: {port}")
    return match.group("action").lower() == "permit"


def _policy_has_expansion(rules: Iterable[str]) -> bool:
    expands = False
    for rule in rules:
        expands = _rule_expands_permissions(rule) or expands
    return expands


def build_admission(
    firmware: Firmware,
    decision: Decision,
    evidence: Sequence[Evidence],
    policy: Policy,
    *,
    scenario: str,
    generated_at: str,
    ttl_hours: int,
    approval_status: str = "pending",
) -> dict[str, Any]:
    """组装 admission.json 的纯数据对象。"""
    _validate_firmware(firmware)
    if approval_status not in _APPROVAL_STATES:
        raise ValueError(f"approval_status 只接受 {sorted(_APPROVAL_STATES)}")
    if not 1 <= ttl_hours <= 8760:
        raise ValueError("ttl_hours 必须在 1..8760")
    if not policy.rollback_ref:
        raise ValueError("准入契约必须包含 rollback_ref")
    generated = _parse_time(generated_at)
    return {
        "schema": "admission.contract/1",
        "contract_id": _contract_id(firmware, scenario, generated_at),
        "generated_at": generated_at,
        "expires_at": (generated + timedelta(hours=ttl_hours)).isoformat(),
        "scenario": scenario,
        "approval_status": approval_status,
        "firmware": {
            "id": firmware.id,
            "vendor": firmware.vendor,
            "model": firmware.model,
            "version": firmware.version,
            "sha256": firmware.sha256,
            "source_url": firmware.source_url,
        },
        "decision": {
            "verdict": decision.verdict.value,
            "confidence": decision.confidence,
            "exposure": decision.exposure,
            "reasons": list(decision.reasons),
            "evidence_ids": [item.id for item in evidence],
        },
        "policy": {
            "granularity": policy.granularity.value,
            "rule_format": policy.rule_format.value,
            "asn_fallback": policy.asn_fallback,
            "rollback_ref": policy.rollback_ref,
            "lease_expires_at": policy.lease_expires_at,
            "source_run_ids": list(policy.source_run_ids),
            "approval_status": policy.approval_status,
            "approval_ref": policy.approval_ref,
        },
    }


def _prepare_contract_directory(root: Path) -> None:
    """只允许创建空目录或覆盖已知契约文件，避免发布脏包。"""
    if _is_redirecting_directory(root):
        raise ValueError(f"契约输出路径不能是 symlink 或 junction: {root}")
    if root.exists():
        if not root.is_dir():
            raise ValueError(f"契约输出路径不是普通目录: {root}")
        allowed = _CONTRACT_FILES | {"manifest.sha256"}
        try:
            entries = list(root.iterdir())
        except OSError as exc:
            raise ValueError(f"无法检查契约输出目录: {root}") from exc
        unknown = sorted(item.name for item in entries if item.name not in allowed)
        if unknown:
            raise ValueError(
                "契约目标目录包含未允许文件或目录，拒绝覆盖: "
                + ", ".join(unknown)
            )
        for item in entries:
            try:
                info = os.lstat(item)
            except OSError as exc:
                raise ValueError(f"无法检查契约目标文件: {item}") from exc
            if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
                raise ValueError(f"契约目标目录包含非普通文件: {item.name}")
            if info.st_nlink != 1:
                raise ValueError(f"契约目标目录包含硬链接，拒绝覆盖: {item.name}")
        return
    root.mkdir(parents=True, exist_ok=False)


def write_contract_package(
    out_dir: str | Path,
    firmware: Firmware,
    decision: Decision,
    evidence: Sequence[Evidence],
    policy: Policy,
    endpoints: Iterable[Endpoint],
    *,
    scenario: str,
    generated_at: str,
    ttl_hours: int,
    mud_url: str,
    approval_status: str = "pending",
    mud_signature_url: str | None = None,
    mud_signature_path: str | Path | None = None,
    mud_trust_anchor_path: str | Path | None = None,
    mud_device_cert_path: str | Path | None = None,
    mud_expected_signer_subject: str | None = None,
    mud_policy_origin: MudPolicyOrigin | str = MudPolicyOrigin.OBSERVED_RECOMMENDATION,
    mud_last_update: str | None = None,
    mud_original_path: str | Path | None = None,
) -> ContractPackage:
    """写出可审计契约包并生成 `manifest.sha256`。"""
    root = Path(out_dir)
    _prepare_contract_directory(root)
    origin = MudPolicyOrigin(mud_policy_origin)
    if not policy.rollback_ref:
        raise ValueError("准入契约必须包含 rollback_ref")
    rejected = decision.verdict is Verdict.REJECT
    has_permit_rule = _policy_has_expansion(policy.rules)
    if rejected and has_permit_rule:
        raise ValueError("reject 判定不得携带 permit 策略")
    mud = build_mud_file(
        firmware,
        endpoints,
        mud_url=mud_url,
        last_update=mud_last_update or generated_at,
        forwarding="drop" if rejected else "accept",
        mud_signature_url=mud_signature_url,
    )
    canonical_mud_bytes = render_mud_json(mud).encode("utf-8")
    original_mud_bytes = None
    if mud_original_path is not None:
        original_mud_bytes = Path(mud_original_path).read_bytes()
        try:
            original_document = json.loads(original_mud_bytes)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError(f"MUD 原始文件不是有效 UTF-8 JSON: {exc}") from None
        if original_document != mud:
            raise ValueError("MUD 原始文件与本次生成的规范化 MUD 语义不一致")
    effective_mud_bytes = original_mud_bytes or canonical_mud_bytes
    provenance = assess_mud_trust(
        mud,
        assessed_at=_parse_time(generated_at),
        policy_origin=mud_policy_origin,
        approval_status=approval_status,
        signature_path=mud_signature_path,
        trust_anchor_path=mud_trust_anchor_path,
        device_cert_path=mud_device_cert_path,
        expected_signer_subject=mud_expected_signer_subject,
        mud_bytes=original_mud_bytes,
        work_dir=root,
    )
    mud_has_accept = any(
        ace.get("actions", {}).get("forwarding") == "accept"
        for acl in mud["ietf-access-control-list:acls"]["acl"]
        for ace in acl["aces"]["ace"]
    )
    if (
        has_permit_rule or mud_has_accept
    ) and not provenance["may_expand_permissions"]:
        raise ValueError(
            f"{origin.value} 策略未取得权限扩张许可，禁止携带 permit"
        )
    acl_bytes = _json_bytes(
        {
            "schema": "admission.acl/1",
            "granularity": policy.granularity.value,
            "rules": list(policy.rules),
            "asn_fallback": policy.asn_fallback,
            "lease_expires_at": policy.lease_expires_at,
            "source_run_ids": list(policy.source_run_ids),
            "approval_status": policy.approval_status,
            "approval_ref": policy.approval_ref,
        }
    )
    provenance["artifacts"]["policy_acl_sha256"] = hashlib.sha256(
        acl_bytes
    ).hexdigest()
    provenance["artifacts"]["policy_intent_sha256"] = hashlib.sha256(
        json.dumps(
            list(policy.rules),
            ensure_ascii=False,
            separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()
    admission = build_admission(
        firmware,
        decision,
        evidence,
        policy,
        scenario=scenario,
        generated_at=generated_at,
        ttl_hours=ttl_hours,
        approval_status=approval_status,
    )
    admission["policy"]["provenance_file"] = "policy.provenance.json"
    admission["policy"]["may_expand_permissions"] = provenance[
        "may_expand_permissions"
    ]
    payloads = {
        "admission.json": _json_bytes(admission),
        "evidence.json": _json_bytes(
            {"firmware_id": firmware.id, "items": [_evidence_payload(x) for x in evidence]}
        ),
        "policy.mud.json": effective_mud_bytes,
        "policy.provenance.json": _json_bytes(provenance),
        "policy.acl.json": acl_bytes,
        "rollback.json": _json_bytes(
            {"schema": "admission.rollback/1", "reference": policy.rollback_ref}
        ),
    }
    if set(payloads) != _CONTRACT_FILES:
        raise ValueError("契约文件集合与 manifest 规范不一致")
    manifest = {
        name: hashlib.sha256(content).hexdigest()
        for name, content in sorted(payloads.items())
    }
    for name, content in payloads.items():
        _atomic_write(root / name, content)
    manifest_text = "".join(f"{digest}  {name}\n" for name, digest in manifest.items())
    _atomic_write(root / "manifest.sha256", manifest_text.encode("utf-8"))
    if not verify_manifest(root):
        raise ValueError(f"契约包写入后自校验失败: {root}")
    return ContractPackage(root, sorted(manifest), manifest)


def verify_manifest(out_dir: str | Path) -> bool:
    """验证固定契约文件集合、哈希清单和目录完整性。"""
    raw_root = Path(out_dir)
    if _is_redirecting_directory(raw_root):
        return False
    try:
        root = raw_root.resolve(strict=True)
    except OSError:
        return False
    if not root.is_dir() or _is_redirecting_directory(root):
        return False
    manifest_path = root / "manifest.sha256"
    if not _single_link_regular_file(manifest_path):
        return False

    expected_entries = _CONTRACT_FILES | {"manifest.sha256"}
    try:
        directory_entries = {item.name for item in root.iterdir()}
    except OSError:
        return False
    if directory_entries != expected_entries:
        return False
    for item in root.iterdir():
        if not _single_link_regular_file(item):
            return False

    try:
        lines = manifest_path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError):
        return False
    if len(lines) != len(_CONTRACT_FILES):
        return False

    seen: set[str] = set()
    for line in lines:
        match = _MANIFEST_LINE.fullmatch(line)
        if match is None:
            return False
        digest, name = match.groups()
        if name not in _CONTRACT_FILES or name in seen:
            return False
        seen.add(name)
        target = root / name
        if not _single_link_regular_file(target):
            return False
        try:
            if target.resolve(strict=True).parent != root:
                return False
        except OSError:
            return False
        try:
            actual = hashlib.sha256(target.read_bytes()).hexdigest()
        except OSError:
            return False
        if actual != digest:
            return False
    return seen == _CONTRACT_FILES


def _load_evidence(path: str | Path) -> list[Evidence]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    items = data.get("evidence", data) if isinstance(data, dict) else data
    if not isinstance(items, list):
        raise ValueError("evidence JSON 必须是 list 或含 evidence 字段的对象")
    return [
        Evidence(
            id=item["id"],
            firmware_id=item["firmware_id"],
            check_code=item["check_code"],
            level=item["level"],
            confidence=item["confidence"],
            raw_ref=item["raw_ref"],
            detail=item.get("detail", ""),
        )
        for item in items
    ]


def _parse_args(argv: Sequence[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="evidence JSON → 准入契约包")
    parser.add_argument("--evidence", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--firmware-id", required=True)
    parser.add_argument("--vendor", required=True)
    parser.add_argument("--model", required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--source-url", default="")
    parser.add_argument("--scenario", default="campus")
    parser.add_argument("--generated-at", default=None)
    parser.add_argument("--ttl-hours", type=int, default=24)
    parser.add_argument("--mud-url", default=None)
    parser.add_argument(
        "--approval-status",
        choices=sorted(_APPROVAL_STATES),
        default="pending",
    )
    parser.add_argument("--mud-signature-url", default=None)
    parser.add_argument("--mud-signature-file", default=None)
    parser.add_argument("--mud-trust-anchor", default=None)
    parser.add_argument("--mud-device-cert", default=None)
    parser.add_argument("--mud-expected-signer", default=None)
    parser.add_argument("--mud-last-update", default=None)
    parser.add_argument("--mud-original-file", default=None)
    parser.add_argument(
        "--mud-policy-origin",
        choices=[item.value for item in MudPolicyOrigin],
        default=MudPolicyOrigin.OBSERVED_RECOMMENDATION.value,
    )
    parser.add_argument("--outcomes", default=None)
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    """CLI：从 evidence 重新计算判定与策略，再导出标准准入契约。"""
    args = _parse_args(argv)
    generated_at = args.generated_at or datetime.now(timezone.utc).isoformat()
    out_dir = Path(args.out)
    mud_url = args.mud_url or (
        "https://raw.githubusercontent.com/langqwu/firmware-admission/main/"
        f"{out_dir.as_posix()}/policy.mud.json"
    )
    firmware = Firmware(
        id=args.firmware_id,
        vendor=args.vendor,
        model=args.model,
        version=args.version,
        sha256=args.sha256,
        source_url=args.source_url,
    )
    try:
        evidence = _load_evidence(args.evidence)
        checks = load_checks()
        outcome_map = None
        if args.outcomes:
            document = load_outcomes(
                args.outcomes,
                expected_codes={check.code for check in checks},
                require_complete=True,
            )
            if document.firmware_id != firmware.id:
                raise ValueError(
                    f"outcomes.firmware_id={document.firmware_id!r} "
                    f"与 {firmware.id!r} 不一致"
                )
            outcome_map = document.status_map()
        exposure = assess_exposure(evidence, checks, outcome_map)
        decision = decision_from_exposure(firmware.id, evidence, exposure)
        endpoints = endpoints_from_evidence(evidence)
        policy = build_policy(
            firmware.id,
            endpoints,
            rollback_ref=f"remove admission contract {firmware.id}",
            action="deny" if decision.verdict is Verdict.REJECT else "permit",
        )
        package = write_contract_package(
            out_dir,
            firmware,
            decision,
            evidence,
            policy,
            endpoints,
            scenario=args.scenario,
            generated_at=generated_at,
            ttl_hours=args.ttl_hours,
            mud_url=mud_url,
            mud_signature_url=args.mud_signature_url,
            mud_signature_path=args.mud_signature_file,
            mud_trust_anchor_path=args.mud_trust_anchor,
            mud_device_cert_path=args.mud_device_cert,
            mud_expected_signer_subject=args.mud_expected_signer,
            mud_policy_origin=args.mud_policy_origin,
            approval_status=args.approval_status,
            mud_last_update=args.mud_last_update,
            mud_original_path=args.mud_original_file,
        )
    except (OSError, KeyError, ValueError) as exc:
        print(f"契约生成失败: {exc}", file=sys.stderr)
        return 2
    print(f"契约目录: {package.out_dir}")
    print(f"文件: {', '.join(package.files)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
