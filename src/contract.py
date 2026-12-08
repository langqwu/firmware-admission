"""准入契约包生成：证据、决定、策略、MUD、回滚与哈希清单。"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable, Sequence

from src.exposure import assess_exposure, load_checks
from src.mud import build_mud_file, render_mud_json
from src.outcomes import load_outcomes
from src.policy import Endpoint, build_policy, endpoints_from_evidence
from src.report import decision_from_exposure
from src.schema import Decision, Evidence, Firmware, Policy

__all__ = [
    "ContractPackage",
    "build_admission",
    "main",
    "verify_manifest",
    "write_contract_package",
]

_APPROVAL_STATES = {"pending", "approved", "rejected"}


@dataclass(frozen=True)
class ContractPackage:
    """一次契约导出结果。"""

    out_dir: Path
    files: list[str]
    manifest: dict[str, str]


def _json_bytes(value: Any) -> bytes:
    text = json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    return text.encode("utf-8")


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
        },
    }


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
) -> ContractPackage:
    """写出可审计契约包并生成 `manifest.sha256`。"""
    root = Path(out_dir)
    root.mkdir(parents=True, exist_ok=True)
    mud = build_mud_file(
        firmware,
        endpoints,
        mud_url=mud_url,
        last_update=generated_at,
    )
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
    payloads = {
        "admission.json": _json_bytes(admission),
        "evidence.json": _json_bytes(
            {"firmware_id": firmware.id, "items": [_evidence_payload(x) for x in evidence]}
        ),
        "policy.mud.json": render_mud_json(mud).encode("utf-8"),
        "policy.acl.json": _json_bytes(
            {
                "schema": "admission.acl/1",
                "granularity": policy.granularity.value,
                "rules": list(policy.rules),
                "asn_fallback": policy.asn_fallback,
            }
        ),
        "rollback.json": _json_bytes(
            {"schema": "admission.rollback/1", "reference": policy.rollback_ref}
        ),
    }
    manifest = {
        name: hashlib.sha256(content).hexdigest()
        for name, content in sorted(payloads.items())
    }
    for name, content in payloads.items():
        (root / name).write_bytes(content)
    manifest_text = "".join(f"{digest}  {name}\n" for name, digest in manifest.items())
    (root / "manifest.sha256").write_text(manifest_text, encoding="utf-8", newline="\n")
    return ContractPackage(root, sorted(manifest), manifest)


def verify_manifest(out_dir: str | Path) -> bool:
    """验证契约包哈希清单；缺失、路径越界或内容变化返回 False。"""
    root = Path(out_dir)
    manifest_path = root / "manifest.sha256"
    if not manifest_path.is_file():
        return False
    for line in manifest_path.read_text(encoding="utf-8").splitlines():
        digest, _, name = line.partition("  ")
        target = (root / name).resolve()
        if not name or target.parent != root.resolve() or not target.is_file():
            return False
        if hashlib.sha256(target.read_bytes()).hexdigest() != digest:
            return False
    return True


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
        )
    except (OSError, KeyError, ValueError) as exc:
        print(f"契约生成失败: {exc}", file=sys.stderr)
        return 2
    print(f"契约目录: {package.out_dir}")
    print(f"文件: {', '.join(package.files)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
