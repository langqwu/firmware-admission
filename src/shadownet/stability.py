"""三次独立重置、端点漂移与策略差量报告。

本模块只读取既有 ``run.json`` / ``flows.jsonl``，不从单次运行推断跨设备
泛化。阈值在运行前由配置文件冻结，报告记录阈值 SHA-256。
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
import re
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping, Sequence

from src.config import load_yaml
from src.policy import (
    ConsensusApproval,
    ConsensusPolicy,
    Endpoint,
    build_consensus_policy,
)

__all__ = [
    "DEFAULT_THRESHOLD_PATH",
    "analyze_stability",
    "consume_policy_consensus_bundle",
    "load_thresholds",
    "main",
    "revoke_policy_consensus_bundle",
    "verify_policy_consensus_bundle",
    "write_policy_consensus_bundle",
    "write_stability_bundle",
    "write_stability_card_bundle",
]

DEFAULT_THRESHOLD_PATH = Path("configs/shadownet/stability.yaml")
_RUN_SCHEMA = "firmware-admission.stability-run/1"
_REPORT_SCHEMA = "firmware-admission.stability-report/1"
_PASS_GATE_EVIDENCE_SCHEMA = "firmware-admission.stability-evidence/1"
_POLICY_CONSENSUS_SCHEMA = "firmware-admission.policy-consensus-bundle/1"
_POLICY_ROLLBACK_SCHEMA = "firmware-admission.policy-rollback-plan/1"
_POLICY_REVOCATION_SCHEMA = "firmware-admission.policy-revocation/1"
_SLUG = re.compile(r"[^A-Za-z0-9._-]+")


@dataclass(frozen=True)
class StabilityThresholds:
    minimum_runs: int
    minimum_all_round_jaccard: float
    maximum_new_endpoint_ratio: float
    maximum_changed_rule_count: int
    minimum_policy_jaccard: float
    require_all_reachable: bool
    maximum_lease_hours: int
    expansion_requires_manual_approval: bool
    registered_at: str
    sha256: str


def _number(value: Any, field: str, minimum: float, maximum: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{field} 必须是数值")
    result = float(value)
    if not minimum <= result <= maximum:
        raise ValueError(f"{field} 必须在 [{minimum}, {maximum}]")
    return result


def _integer(value: Any, field: str, minimum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise ValueError(f"{field} 必须是 >= {minimum} 的整数")
    return value


def load_thresholds(path: str | Path = DEFAULT_THRESHOLD_PATH) -> StabilityThresholds:
    source = Path(path)
    data = load_yaml(source)
    if data.get("schema") != "firmware-admission.stability-thresholds/1":
        raise ValueError("稳定性阈值 schema 不匹配")
    if data.get("provisional") is not True:
        raise ValueError("稳定性阈值必须明确标记 provisional: true")
    registered_at = data.get("registered_at")
    if not isinstance(registered_at, str):
        raise ValueError("registered_at 必须是 ISO 8601 字符串")
    try:
        parsed = datetime.fromisoformat(registered_at.replace("Z", "+00:00"))
    except ValueError:
        raise ValueError("registered_at 必须是 ISO 8601 字符串") from None
    if parsed.tzinfo is None:
        raise ValueError("registered_at 必须包含时区")
    try:
        endpoint = data["endpoint"]
        policy = data["policy"]
        services = data["key_services"]
        lease = data["lease"]
    except KeyError as exc:
        raise ValueError(f"稳定性阈值缺少字段: {exc.args[0]}") from None
    if not isinstance(endpoint, dict) or not isinstance(policy, dict):
        raise ValueError("endpoint/policy 必须是对象")
    if not isinstance(services, dict) or not isinstance(lease, dict):
        raise ValueError("key_services/lease 必须是对象")
    if services.get("require_all_reachable") is not True:
        raise ValueError("P0-03 要求关键服务三轮均可达")
    if lease.get("expansion_requires_manual_approval") is not True:
        raise ValueError("权限扩张必须要求人工批准")
    return StabilityThresholds(
        minimum_runs=_integer(data.get("minimum_runs"), "minimum_runs", 3),
        minimum_all_round_jaccard=_number(
            endpoint.get("minimum_all_round_jaccard"),
            "endpoint.minimum_all_round_jaccard",
            0.0,
            1.0,
        ),
        maximum_new_endpoint_ratio=_number(
            endpoint.get("maximum_new_endpoint_ratio"),
            "endpoint.maximum_new_endpoint_ratio",
            0.0,
            1.0,
        ),
        maximum_changed_rule_count=_integer(
            policy.get("maximum_changed_rule_count"),
            "policy.maximum_changed_rule_count",
            0,
        ),
        minimum_policy_jaccard=_number(
            policy.get("minimum_jaccard"),
            "policy.minimum_jaccard",
            0.0,
            1.0,
        ),
        require_all_reachable=True,
        maximum_lease_hours=_integer(
            lease.get("maximum_hours_without_approval"),
            "lease.maximum_hours_without_approval",
            1,
        ),
        expansion_requires_manual_approval=True,
        registered_at=registered_at,
        sha256=hashlib.sha256(source.read_bytes()).hexdigest(),
    )


def _load_json(path: Path) -> dict[str, Any]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise ValueError(f"{path} 必须是 JSON 对象")
    return payload


def _endpoint(flow: dict[str, Any]) -> str:
    proto = str(flow.get("proto") or "").lower()
    port = flow.get("dport")
    if not proto or isinstance(port, bool) or not isinstance(port, int):
        raise ValueError("flows 记录缺少 proto/dport")
    domain = flow.get("domain")
    host = domain if isinstance(domain, str) and domain.strip() else flow.get("dst")
    if not isinstance(host, str) or not host.strip():
        raise ValueError("flows 记录缺少 domain/dst")
    return f"{host.strip().lower()}:{port}/{proto}"


def _flow_endpoints(
    path: Path, *, source_ip: str | None = None
) -> tuple[str, ...]:
    values: set[str] = set()
    if not path.is_file():
        raise FileNotFoundError(f"缺少 flows.jsonl: {path}")
    for line_no, line in enumerate(
        path.read_text(encoding="utf-8").splitlines(), start=1
    ):
        if not line.strip():
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"{path}:{line_no} JSONL 非法: {exc.msg}") from None
        if not isinstance(item, dict):
            raise ValueError(f"{path}:{line_no} 必须是 JSON 对象")
        packets = item.get("packets")
        if isinstance(packets, bool) or not isinstance(packets, int) or packets < 1:
            raise ValueError(f"{path}:{line_no} packets 必须是正整数")
        if source_ip is not None and item.get("src") != source_ip:
            continue
        values.add(_endpoint(item))
    if not values:
        scope = f"固件源 {source_ip} " if source_ip else ""
        raise ValueError(f"{path} 没有可比较的{scope}端点")
    return tuple(sorted(values))


def _device_source(root: Path) -> str | None:
    plan_path = root / "plan.json"
    if not plan_path.is_file():
        return None
    payload = _load_json(plan_path)
    metadata = payload.get("metadata")
    if not isinstance(metadata, dict):
        raise ValueError(f"{plan_path} 缺少 metadata")
    source = metadata.get("guest_ip")
    if not isinstance(source, str) or not source.strip():
        raise ValueError(f"{plan_path} 缺少 guest_ip")
    return source.strip()


def _key_services(summary: dict[str, Any]) -> dict[str, bool]:
    observed: dict[str, bool] = {}
    replay = summary.get("replay")
    if isinstance(replay, dict):
        total = replay.get("allowed_total")
        blocked = replay.get("allowed_blocked")
        if isinstance(total, int) and total > 0:
            if isinstance(blocked, bool) or not isinstance(blocked, int):
                raise ValueError("run.replay.allowed_blocked 必须是整数")
            observed["replay-allowed"] = blocked == 0
    verify = summary.get("verify")
    checks = verify.get("checks") if isinstance(verify, dict) else None
    if isinstance(checks, dict):
        for name, value in checks.items():
            if name.startswith("allow_") and isinstance(value, bool):
                observed[f"forward:{name}"] = value
    if not observed:
        raise ValueError("run.json 未提供关键服务可达性，禁止生成稳定性结论")
    return observed


def _policy_rules(summary: dict[str, Any]) -> tuple[str, ...]:
    raw = summary.get("policy_rule_texts", [])
    if not isinstance(raw, list) or any(
        not isinstance(item, str) or not item.strip() for item in raw
    ):
        raise ValueError("run.policy_rule_texts 必须是非空字符串数组")
    return tuple(sorted(set(raw)))


def _snapshot(run_dir: str | Path) -> dict[str, Any]:
    root = Path(run_dir)
    summary = _load_json(root / "run.json")
    run_id = summary.get("run_id")
    if not isinstance(run_id, str) or not run_id.strip():
        raise ValueError(f"{root}/run.json 缺少 run_id")
    device_source = _device_source(root)
    return {
        "run_id": run_id,
        "source_run_dir": root.as_posix(),
        "firmware_id": summary.get("firmware"),
        "endpoints": _flow_endpoints(
            root / "flows.jsonl", source_ip=device_source
        ),
        "key_services": _key_services(summary),
        "policy_rules": _policy_rules(summary),
    }


def _jaccard(left: set[str], right: set[str]) -> float:
    union = left | right
    return len(left & right) / len(union) if union else 1.0


def analyze_stability(
    run_dirs: Sequence[str | Path],
    *,
    threshold_path: str | Path = DEFAULT_THRESHOLD_PATH,
) -> dict[str, Any]:
    thresholds = load_thresholds(threshold_path)
    if len(run_dirs) < thresholds.minimum_runs:
        raise ValueError(
            f"独立重置次数 {len(run_dirs)} < {thresholds.minimum_runs}"
        )
    snapshots = [_snapshot(path) for path in run_dirs]
    run_ids = [item["run_id"] for item in snapshots]
    if len(set(run_ids)) != len(run_ids):
        raise ValueError("run_id 必须唯一，重复启动不能冒充新样本")
    firmwares = {item["firmware_id"] for item in snapshots if item["firmware_id"]}
    if len(firmwares) > 1:
        raise ValueError("稳定性比较只能针对同一固件")

    endpoint_sets = [set(item["endpoints"]) for item in snapshots]
    endpoint_union = set().union(*endpoint_sets)
    endpoint_common = set.intersection(*endpoint_sets)
    all_round_jaccard = (
        len(endpoint_common) / len(endpoint_union) if endpoint_union else 0.0
    )
    pairwise = [
        {
            "left": run_ids[left],
            "right": run_ids[right],
            "jaccard": round(_jaccard(endpoint_sets[left], endpoint_sets[right]), 6),
        }
        for left in range(len(run_ids))
        for right in range(left + 1, len(run_ids))
    ]
    minimum_pairwise = min(item["jaccard"] for item in pairwise)
    new_ratios = [
        len(values - endpoint_common) / len(values) for values in endpoint_sets
    ]
    maximum_new_ratio = max(new_ratios)

    policy_sets = [set(item["policy_rules"]) for item in snapshots]
    policy_pairwise = [
        {
            "left": run_ids[left],
            "right": run_ids[right],
            "jaccard": round(_jaccard(policy_sets[left], policy_sets[right]), 6),
            "added": sorted(policy_sets[right] - policy_sets[left]),
            "removed": sorted(policy_sets[left] - policy_sets[right]),
            "changed": len(policy_sets[left] ^ policy_sets[right]),
        }
        for left in range(len(run_ids))
        for right in range(left + 1, len(run_ids))
    ]
    minimum_policy_jaccard = min(item["jaccard"] for item in policy_pairwise)
    maximum_policy_change = max(item["changed"] for item in policy_pairwise)

    service_names = [set(item["key_services"]) for item in snapshots]
    services_have_same_names = all(
        names == service_names[0] for names in service_names[1:]
    )
    aggregate_services: dict[str, bool] = {}
    if services_have_same_names:
        for name in sorted(service_names[0]):
            aggregate_services[name] = all(
                item["key_services"][name] for item in snapshots
            )

    checks = {
        "minimum_runs": len(run_ids) >= thresholds.minimum_runs,
        "all_round_jaccard": (
            all_round_jaccard >= thresholds.minimum_all_round_jaccard
        ),
        "minimum_pairwise_jaccard": (
            minimum_pairwise >= thresholds.minimum_all_round_jaccard
        ),
        "new_endpoint_ratio": (
            maximum_new_ratio <= thresholds.maximum_new_endpoint_ratio
        ),
        "policy_change": (
            maximum_policy_change <= thresholds.maximum_changed_rule_count
        ),
        "policy_jaccard": (
            minimum_policy_jaccard >= thresholds.minimum_policy_jaccard
        ),
        "key_services": (
            services_have_same_names
            and bool(aggregate_services)
            and all(aggregate_services.values())
        ),
    }
    stable = all(checks.values())
    return {
        "schema": _REPORT_SCHEMA,
        "firmware_id": next(iter(firmwares)) if firmwares else None,
        "run_ids": run_ids,
        "endpoint_sets": [sorted(values) for values in endpoint_sets],
        "endpoint_common": sorted(endpoint_common),
        "endpoint_union": sorted(endpoint_union),
        "endpoint_jaccard": round(all_round_jaccard, 6),
        "minimum_pairwise_jaccard": round(minimum_pairwise, 6),
        "pairwise_jaccard": pairwise,
        "maximum_new_endpoint_ratio": round(maximum_new_ratio, 6),
        "policy_rule_sets": [sorted(values) for values in policy_sets],
        "policy_pairwise": policy_pairwise,
        "minimum_policy_jaccard": round(minimum_policy_jaccard, 6),
        "maximum_changed_rule_count": maximum_policy_change,
        "key_services": [
            {"name": name, "stable": value}
            for name, value in aggregate_services.items()
        ],
        "thresholds": {
            "path": Path(threshold_path).as_posix(),
            "sha256": thresholds.sha256,
            "registered_at": thresholds.registered_at,
            "minimum_runs": thresholds.minimum_runs,
            "minimum_all_round_jaccard": thresholds.minimum_all_round_jaccard,
            "maximum_new_endpoint_ratio": thresholds.maximum_new_endpoint_ratio,
            "maximum_changed_rule_count": thresholds.maximum_changed_rule_count,
            "minimum_policy_jaccard": thresholds.minimum_policy_jaccard,
            "maximum_lease_hours_without_approval": thresholds.maximum_lease_hours,
        },
        "checks": checks,
        "stable": stable,
        "long_lease_allowed": stable,
        "reason_codes": sorted(name for name, passed in checks.items() if not passed),
        "snapshots": snapshots,
    }


def _slug(text: str) -> str:
    return _SLUG.sub("-", text).strip("-._") or "run"


def _atomic_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.tmp")
    temporary.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    os.replace(temporary, path)


def _sha256_file(path: Path) -> str:
    if not path.is_file() or not path.read_bytes():
        raise ValueError(f"缺少非空证据文件: {path.as_posix()}")
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _jsonl_rows(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        raise ValueError(f"缺少运行证据: {path.as_posix()}")
    rows: list[dict[str, Any]] = []
    for line_no, line in enumerate(
        path.read_text(encoding="utf-8").splitlines(), start=1
    ):
        if not line.strip():
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(
                f"{path.as_posix()}:{line_no} JSONL 非法: {exc.msg}"
            ) from None
        if not isinstance(item, dict):
            raise ValueError(
                f"{path.as_posix()}:{line_no} 必须是 JSON 对象"
            )
        rows.append(item)
    if not rows:
        raise ValueError(f"运行证据为空: {path.as_posix()}")
    return rows


def _destination_scope(host: str, *, has_domain: bool) -> str:
    if has_domain:
        return "fqdn"
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return "unresolved-name"
    if address == ipaddress.ip_address("255.255.255.255"):
        return "broadcast"
    if address.is_multicast:
        return "multicast"
    if address.is_loopback:
        return "loopback"
    if address.is_link_local:
        return "link-local"
    if address.is_unspecified:
        return "unspecified"
    if address.is_private:
        return "private"
    if address.is_global:
        return "global-unicast"
    return "reserved"


def _scheme_for(proto: str, port: int) -> str:
    if proto == "udp":
        return "udp"
    if port == 443:
        return "https"
    if port == 80:
        return "http"
    return "tcp"


def _policy_observations(
    run_dir: Path,
    *,
    run_id: str,
    source_ip: str,
) -> tuple[list[Endpoint], list[dict[str, Any]]]:
    plan = _load_json(run_dir / "plan.json")
    metadata = plan.get("metadata")
    if not isinstance(metadata, Mapping):
        raise ValueError(f"{run_dir}/plan.json 缺少 metadata")
    routed = metadata.get("routed_topology")
    routed = routed if isinstance(routed, Mapping) else {}
    infrastructure = {
        item
        for item in (
            metadata.get("host_ip"),
            metadata.get("sink_ip"),
            metadata.get("deny_sink_ip"),
            metadata.get("unknown_sink_ip"),
            routed.get("probe_ip"),
        )
        if isinstance(item, str) and item.strip()
    }

    eligible: dict[tuple[str, int, str], Endpoint] = {}
    observations: list[dict[str, Any]] = []
    for flow in _jsonl_rows(run_dir / "flows.jsonl"):
        if flow.get("src") != source_ip:
            continue
        proto = str(flow.get("proto") or "").lower()
        port = flow.get("dport")
        if proto not in {"tcp", "udp"} or isinstance(port, bool) or not isinstance(port, int):
            raise ValueError(f"{run_id} flows 记录缺少合法 proto/dport")
        dst = flow.get("dst")
        if not isinstance(dst, str) or not dst.strip():
            raise ValueError(f"{run_id} flows 记录缺少 dst")
        domain = flow.get("domain")
        has_domain = isinstance(domain, str) and bool(domain.strip())
        host = domain.strip().lower() if has_domain else dst.strip().lower()
        scheme = _scheme_for(proto, port)
        scope = _destination_scope(host, has_domain=has_domain)
        reasons: list[str] = []
        if dst in infrastructure:
            reasons.append("test-infrastructure-endpoint")
        if flow.get("response_seen") is not True:
            reasons.append("no-successful-response")
        if not has_domain and scope != "global-unicast":
            reasons.append(f"non-global-destination:{scope}")
        raw_ref = f"flows.jsonl#flow={flow.get('flow_id')}"
        observations.append(
            {
                "run_id": run_id,
                "raw_ref": raw_ref,
                "endpoint": f"{host}:{port}/{proto}",
                "proto": proto,
                "port": port,
                "domain": domain if has_domain else None,
                "destination": dst,
                "destination_scope": scope,
                "response_seen": flow.get("response_seen") is True,
                "packets": flow.get("packets"),
                "eligible": not reasons,
                "exclusion_reasons": reasons,
            }
        )
        if reasons:
            continue
        endpoint = Endpoint(
            host=host,
            port=port,
            scheme=scheme,
            evidence_id=f"{run_id}:{raw_ref}",
        )
        eligible[(endpoint.host, endpoint.port, endpoint.scheme)] = endpoint
    return (
        sorted(
            eligible.values(),
            key=lambda item: (item.host, item.port, item.scheme),
        ),
        observations,
    )


def _latest_verification_time(run_dirs: Sequence[str | Path]) -> str:
    values: list[datetime] = []
    for run_dir in run_dirs:
        rows = _jsonl_rows(Path(run_dir) / "verification.jsonl")
        timestamp = rows[-1].get("ts")
        if not isinstance(timestamp, str):
            raise ValueError(f"{run_dir}/verification.jsonl 缺少 ts")
        try:
            parsed = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
        except ValueError:
            raise ValueError(f"{run_dir}/verification.jsonl ts 非法") from None
        if parsed.tzinfo is None:
            raise ValueError(f"{run_dir}/verification.jsonl ts 必须包含时区")
        values.append(parsed)
    return max(values).astimezone().isoformat()


def _canonical_sha256(payload: Any) -> str:
    text = json.dumps(
        payload,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _aware_utc(value: str | datetime, field: str) -> datetime:
    if isinstance(value, str):
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            raise ValueError(f"{field} 必须是 ISO 8601 时间") from None
    elif isinstance(value, datetime):
        parsed = value
    else:
        raise ValueError(f"{field} 必须是 ISO 8601 时间或 datetime")
    if parsed.tzinfo is None:
        raise ValueError(f"{field} 必须包含时区")
    return parsed.astimezone(timezone.utc)


def _consensus_payload(consensus: ConsensusPolicy) -> dict[str, Any]:
    return {
        "firmware_id": consensus.policy.firmware_id,
        "granularity": consensus.policy.granularity.value,
        "rule_format": consensus.policy.rule_format.value,
        "rules": list(consensus.policy.rules),
        "rule_count": len(consensus.policy.rules),
        "asn_fallback": consensus.policy.asn_fallback,
        "rollback_ref": consensus.policy.rollback_ref,
        "lease_expires_at": consensus.policy.lease_expires_at,
        "source_run_ids": list(consensus.policy.source_run_ids),
        "approval_status": consensus.policy.approval_status,
        "approval_ref": consensus.policy.approval_ref,
    }


def _policy_manifest_files(root: Path) -> tuple[str, ...]:
    names = ["consensus.json", "policy.json", "rollback.json"]
    if (root / "revocation.json").is_file():
        names.append("revocation.json")
    return tuple(names)


def _write_policy_manifest(root: Path) -> None:
    manifest_lines = [
        f"{_sha256_file(root / name)}  {name}"
        for name in _policy_manifest_files(root)
    ]
    (root / "manifest.sha256").write_text(
        "\n".join(manifest_lines) + "\n",
        encoding="utf-8",
        newline="\n",
    )


def _verify_policy_rollback(
    consensus: Mapping[str, Any],
    policy: Mapping[str, Any],
    rollback: Mapping[str, Any],
) -> bool:
    consensus_policy = consensus.get("policy")
    if not isinstance(consensus_policy, Mapping):
        return False
    rules = policy.get("rules")
    commands = rollback.get("commands")
    reference = policy.get("rollback_ref")
    if not isinstance(rules, list) or not isinstance(commands, list):
        return False
    if not isinstance(reference, str) or not reference.strip():
        return False
    if not all(isinstance(command, str) and command.strip() for command in commands):
        return False
    if rules and reference not in commands:
        return False
    if not rules and commands:
        return False
    return (
        rollback.get("schema") == _POLICY_ROLLBACK_SCHEMA
        and rollback.get("reference") == reference
        and consensus_policy.get("rollback_ref") == reference
        and rollback.get("policy_fingerprint") == consensus.get("fingerprint")
        and rollback.get("source_run_ids") == consensus.get("source_run_ids")
        and rollback.get("rules_to_remove") == rules
    )


def _verify_policy_revocation(
    root: Path, consensus: Mapping[str, Any]
) -> bool:
    path = root / "revocation.json"
    if not path.is_file():
        return True
    try:
        revocation = _load_json(path)
        _aware_utc(revocation.get("revoked_at"), "revocation.revoked_at")
    except (OSError, TypeError, ValueError):
        return False
    return (
        revocation.get("schema") == _POLICY_REVOCATION_SCHEMA
        and revocation.get("policy_fingerprint") == consensus.get("fingerprint")
        and isinstance(revocation.get("revoked_by"), str)
        and bool(revocation["revoked_by"].strip())
        and isinstance(revocation.get("reference"), str)
        and bool(revocation["reference"].strip())
    )


def write_policy_consensus_bundle(
    run_dirs: Sequence[str | Path],
    out_dir: str | Path,
    *,
    firmware_id: str,
    rollback_ref: str,
    generated_at: str | None = None,
    lease_hours: int = 24,
    approval: ConsensusApproval | None = None,
    threshold_path: str | Path = DEFAULT_THRESHOLD_PATH,
) -> dict[str, Any]:
    """从至少三次独立重置生成 fail-closed 运行期策略共识。"""

    if not firmware_id.strip():
        raise ValueError("firmware_id 不能为空")
    if not rollback_ref.strip():
        raise ValueError("rollback_ref 不能为空")
    report = analyze_stability(run_dirs, threshold_path=threshold_path)
    if report["stable"] is not True:
        raise ValueError("稳定性未达冻结阈值，禁止生成运行期策略共识")
    snapshots = report["snapshots"]
    snapshot_by_id = {
        item["run_id"]: item for item in snapshots if isinstance(item, dict)
    }
    run_ids = list(report["run_ids"])
    if len(run_ids) != len(run_dirs):
        raise ValueError("稳定性报告与输入 run 数量不一致")

    eligible_runs: list[list[Endpoint]] = []
    run_evidence: list[dict[str, Any]] = []
    all_observations: list[dict[str, Any]] = []
    for run_dir, run_id in zip(run_dirs, run_ids, strict=True):
        root = Path(run_dir)
        snapshot = snapshot_by_id.get(run_id)
        if snapshot is None:
            raise ValueError(f"稳定性报告缺少 run: {run_id}")
        source_ip = _device_source(root)
        if source_ip is None:
            raise ValueError(f"{root}/plan.json 缺少 guest_ip")
        eligible, observations = _policy_observations(
            root,
            run_id=run_id,
            source_ip=source_ip,
        )
        eligible_runs.append(eligible)
        all_observations.extend(observations)
        run_evidence.append(
            {
                "run_id": run_id,
                "run_dir": root.as_posix(),
                "device_source": source_ip,
                "plan_sha256": _sha256_file(root / "plan.json"),
                "run_json_sha256": _sha256_file(root / "run.json"),
                "flows_sha256": _sha256_file(root / "flows.jsonl"),
                "verification_sha256": _sha256_file(
                    root / "verification.jsonl"
                ),
                "observed_endpoints": snapshot["endpoints"],
                "eligible_policy_endpoints": [
                    {
                        "host": item.host,
                        "port": item.port,
                        "scheme": item.scheme,
                    }
                    for item in eligible
                ],
            }
        )

    created_at = generated_at or _latest_verification_time(run_dirs)
    consensus = build_consensus_policy(
        firmware_id,
        eligible_runs,
        run_ids,
        rollback_ref=rollback_ref,
        generated_at=created_at,
        lease_hours=lease_hours,
        approval=approval,
        allow_empty_runs=True,
    )
    thresholds = load_thresholds(threshold_path)
    payload: dict[str, Any] = {
        "schema": _POLICY_CONSENSUS_SCHEMA,
        "firmware_id": firmware_id,
        "generated_at": created_at,
        "lease_hours": lease_hours,
        "lease_expires_at": consensus.lease_expires_at,
        "source_run_ids": run_ids,
        "policy": _consensus_payload(consensus),
        "consensus": consensus.to_dict(),
        "runs": run_evidence,
        "observations": all_observations,
        "scope_policy": {
            "policy_eligible": (
                "设备源、已观察到成功响应、FQDN 或全球单播目的地址；"
                "测试基础设施地址始终排除"
            ),
            "observation_only": (
                "私有地址、广播、多播、无成功响应和无域名地址只记录，"
                "不自动进入外部 permit"
            ),
            "approval_required_for_expansion": True,
        },
        "stability": {
            "stable": report["stable"],
            "endpoint_jaccard": report["endpoint_jaccard"],
            "minimum_pairwise_jaccard": report["minimum_pairwise_jaccard"],
            "maximum_new_endpoint_ratio": report[
                "maximum_new_endpoint_ratio"
            ],
            "maximum_changed_rule_count": report[
                "maximum_changed_rule_count"
            ],
            "threshold_sha256": thresholds.sha256,
        },
        "network_application": {
            "status": "not_applied",
            "reason": "策略共识生成不等于真实交换机或物理网络下发",
        },
    }
    payload["fingerprint"] = _canonical_sha256(payload)

    root = Path(out_dir)
    root.mkdir(parents=True, exist_ok=True)
    _atomic_json(root / "consensus.json", payload)
    _atomic_json(root / "policy.json", _consensus_payload(consensus))
    rollback = {
        "schema": _POLICY_ROLLBACK_SCHEMA,
        "reference": rollback_ref,
        "policy_fingerprint": payload["fingerprint"],
        "source_run_ids": run_ids,
        "execution_status": "not_tested",
        "commands": [rollback_ref] if consensus.policy.rules else [],
        "rules_to_remove": list(consensus.policy.rules),
        "note": "当前产物未下发到网络；执行回滚前必须用当时活动策略重新生成具体命令。",
    }
    _atomic_json(root / "rollback.json", rollback)
    _write_policy_manifest(root)
    if not verify_policy_consensus_bundle(root):
        raise ValueError("运行期策略共识 manifest 校验失败")
    return payload


def verify_policy_consensus_bundle(out_dir: str | Path) -> bool:
    root = Path(out_dir)
    manifest = root / "manifest.sha256"
    if not manifest.is_file():
        return False
    expected = set(_policy_manifest_files(root))
    rows: dict[str, str] = {}
    for line in manifest.read_text(encoding="utf-8").splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  ([A-Za-z0-9._-]+)", line)
        if match is None or match.group(2) in rows:
            return False
        rows[match.group(2)] = match.group(1)
    if set(rows) != expected:
        return False
    for name, digest in rows.items():
        path = root / name
        if not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            return False
    consensus = _load_json(root / "consensus.json")
    policy = _load_json(root / "policy.json")
    rollback = _load_json(root / "rollback.json")
    if policy.get("source_run_ids") != consensus.get("source_run_ids"):
        return False
    if policy.get("rules") != (consensus.get("policy") or {}).get("rules"):
        return False
    if not _verify_policy_rollback(consensus, policy, rollback):
        return False
    if not _verify_policy_revocation(root, consensus):
        return False
    fingerprint = consensus.get("fingerprint")
    body = {key: value for key, value in consensus.items() if key != "fingerprint"}
    return isinstance(fingerprint, str) and _canonical_sha256(body) == fingerprint


def consume_policy_consensus_bundle(
    out_dir: str | Path,
    *,
    checked_at: str | datetime | None = None,
    revoked_policy_fingerprints: Sequence[str] = (),
) -> dict[str, Any]:
    """验证并返回可消费策略；过期或撤销的策略一律拒绝。"""

    root = Path(out_dir)
    if not verify_policy_consensus_bundle(root):
        raise ValueError("策略共识包校验失败，禁止消费")
    consensus = _load_json(root / "consensus.json")
    fingerprint = consensus.get("fingerprint")
    if (root / "revocation.json").is_file():
        raise ValueError("策略已撤销，禁止消费")
    if fingerprint in set(revoked_policy_fingerprints):
        raise ValueError("策略已撤销，禁止消费")
    expires = _aware_utc(consensus.get("lease_expires_at"), "lease_expires_at")
    now = _aware_utc(checked_at or datetime.now(timezone.utc), "checked_at")
    if now >= expires:
        raise ValueError("策略租约已过期，禁止消费")
    return _load_json(root / "policy.json")


def revoke_policy_consensus_bundle(
    out_dir: str | Path,
    *,
    revoked_at: str | datetime,
    revoked_by: str,
    reference: str,
) -> dict[str, Any]:
    """写入撤销记录并更新 manifest；撤销后的包只能用于审计。"""

    root = Path(out_dir)
    if not verify_policy_consensus_bundle(root):
        raise ValueError("策略共识包校验失败，禁止撤销操作")
    if (root / "revocation.json").is_file():
        raise ValueError("策略已经撤销")
    if not revoked_by.strip() or not reference.strip():
        raise ValueError("revoked_by 和 reference 不能为空")
    consensus = _load_json(root / "consensus.json")
    fingerprint = consensus.get("fingerprint")
    if not isinstance(fingerprint, str):
        raise ValueError("策略共识包缺少 fingerprint")
    payload = {
        "schema": _POLICY_REVOCATION_SCHEMA,
        "policy_fingerprint": fingerprint,
        "revoked_at": _aware_utc(revoked_at, "revoked_at").isoformat(),
        "revoked_by": revoked_by.strip(),
        "reference": reference.strip(),
    }
    _atomic_json(root / "revocation.json", payload)
    _write_policy_manifest(root)
    if not verify_policy_consensus_bundle(root):
        raise ValueError("撤销后 manifest 校验失败")
    return payload


def write_stability_bundle(
    run_dirs: Sequence[str | Path],
    out_dir: str | Path,
    *,
    threshold_path: str | Path = DEFAULT_THRESHOLD_PATH,
) -> dict[str, Any]:
    report = analyze_stability(run_dirs, threshold_path=threshold_path)
    root = Path(out_dir)
    raw_refs: list[str] = []
    for snapshot in report["snapshots"]:
        name = f"run-{_slug(snapshot['run_id'])}.jsonl"
        row = {
            "schema": _RUN_SCHEMA,
            "run_id": snapshot["run_id"],
            "endpoints": snapshot["endpoints"],
            "key_services": [
                {"name": name, "reachable": reachable}
                for name, reachable in snapshot["key_services"].items()
            ],
        }
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n",
            encoding="utf-8",
            newline="\n",
        )
        raw_refs.append(name)
    bundle = {
        **{key: value for key, value in report.items() if key != "snapshots"},
        "schema": _PASS_GATE_EVIDENCE_SCHEMA,
        "analysis_schema": _REPORT_SCHEMA,
        "raw_refs": raw_refs,
    }
    _atomic_json(root / "stability.json", bundle)
    return bundle


def write_stability_card_bundle(
    run_dirs: Sequence[str | Path],
    out_dir: str | Path,
    *,
    threshold_path: str | Path = DEFAULT_THRESHOLD_PATH,
    card_dir: str | Path = "configs/scenarios/cards",
    scenario_dir: str | Path = "configs/scenarios",
) -> dict[str, Any]:
    """生成可复核的三轮稳定性卡回执。

    组合证据保留每次源 run 的 SHA-256 与 run_id；断言只引用组合后的真实
    flow JSONL 和结构化 lineage，不把测试夹具或人工字符串当成稳定性证据。
    """

    bundle = write_stability_bundle(
        run_dirs,
        out_dir,
        threshold_path=threshold_path,
    )
    if not bundle.get("stable"):
        raise ValueError("稳定性未达冻结阈值，禁止生成成功场景卡回执")

    report = analyze_stability(run_dirs, threshold_path=threshold_path)
    root = Path(out_dir)
    combined_flows = root / "flows.jsonl"
    flow_rows: list[dict[str, Any]] = []
    lineage_rows: list[dict[str, Any]] = []
    generated_at = datetime.now().astimezone().isoformat()
    for snapshot in report["snapshots"]:
        source = Path(snapshot["source_run_dir"])
        flows_path = source / "flows.jsonl"
        run_path = source / "run.json"
        source_flows = [
            json.loads(line)
            for line in flows_path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        for item in source_flows:
            if not isinstance(item, dict):
                raise ValueError("源 flows.jsonl 必须是 JSON 对象")
            flow_rows.append({**item, "card_source_run_id": snapshot["run_id"]})
        lineage_rows.append(
            {
                "ts": generated_at,
                "event": "stability.card.source",
                "run_id": snapshot["run_id"],
                "source_run_dir": source.as_posix(),
                "flows_sha256": hashlib.sha256(flows_path.read_bytes()).hexdigest(),
                "run_json_sha256": hashlib.sha256(run_path.read_bytes()).hexdigest(),
                "endpoints": snapshot["endpoints"],
                "key_services": snapshot["key_services"],
            }
        )
    combined_flows.write_text(
        "".join(
            json.dumps(item, ensure_ascii=False, sort_keys=True) + "\n"
            for item in flow_rows
        ),
        encoding="utf-8",
        newline="\n",
    )
    lineage = root / "lineage.jsonl"
    lineage.write_text(
        "".join(
            json.dumps(item, ensure_ascii=False, sort_keys=True) + "\n"
            for item in lineage_rows
        ),
        encoding="utf-8",
        newline="\n",
    )

    from src.shadownet.risk_matrix import (
        load_scenario_cards,
        write_card_execution_receipt,
    )

    card = next(
        (
            item
            for item in load_scenario_cards(card_dir, scenario_dir=scenario_dir)
            if item.card_id == "stability-triple-reset"
        ),
        None,
    )
    if card is None:
        raise ValueError("缺少 stability-triple-reset 场景卡")
    receipt = write_card_execution_receipt(
        card,
        "dir868l-stability-card-c5",
        root,
        execution_status="success",
        invariant_results={
            "jaccard-reported": "pass",
            "drift-blocks-long-lease": "pass",
        },
        invariant_evidence={
            "jaccard-reported": ["flows.jsonl", "lineage.jsonl"],
            "drift-blocks-long-lease": ["lineage.jsonl"],
        },
        assertion_results={
            "round-endpoints": {
                "status": "pass",
                "evidence_refs": ["flows.jsonl"],
                "observed": {
                    "run_ids": report["run_ids"],
                    "endpoint_sets": report["endpoint_sets"],
                    "endpoint_jaccard": report["endpoint_jaccard"],
                },
            },
            "round-third-party": {
                "status": "pass",
                "evidence_refs": ["lineage.jsonl"],
                "observed": {
                    "minimum_pairwise_jaccard": report[
                        "minimum_pairwise_jaccard"
                    ],
                    "maximum_new_endpoint_ratio": report[
                        "maximum_new_endpoint_ratio"
                    ],
                    "maximum_changed_rule_count": report[
                        "maximum_changed_rule_count"
                    ],
                    "stable": report["stable"],
                },
            },
        },
        evidence=[
            {"ref": "flows.jsonl", "kind": "flows"},
            {"ref": "lineage.jsonl", "kind": "log"},
        ],
        scenario_dir=scenario_dir,
    )
    return {
        "stability": bundle,
        "receipt": receipt.to_dict(),
    }


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="src.shadownet.stability",
        description="三次独立重置稳定性分析",
    )
    parser.add_argument("--run", action="append", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--thresholds", default=str(DEFAULT_THRESHOLD_PATH))
    parser.add_argument(
        "--card",
        action="store_true",
        help="同时生成 stability-triple-reset 的 card-run.json",
    )
    parser.add_argument(
        "--policy-consensus",
        action="store_true",
        help="从三次独立重置生成运行期策略共识包",
    )
    parser.add_argument("--firmware-id", default=None)
    parser.add_argument("--rollback-ref", default=None)
    parser.add_argument("--lease-hours", type=int, default=24)
    parser.add_argument("--generated-at", default=None)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    if args.policy_consensus and args.card:
        print("--policy-consensus 与 --card 不能同时使用", file=sys.stderr)
        return 2
    if args.policy_consensus:
        if not args.firmware_id or not args.rollback_ref:
            print(
                "--policy-consensus 需要 --firmware-id 和 --rollback-ref",
                file=sys.stderr,
            )
            return 2
        try:
            payload = write_policy_consensus_bundle(
                args.run,
                args.out,
                firmware_id=args.firmware_id,
                rollback_ref=args.rollback_ref,
                generated_at=args.generated_at,
                lease_hours=args.lease_hours,
                threshold_path=args.thresholds,
            )
        except (OSError, ValueError) as exc:
            print(f"策略共识生成失败: {exc}", file=sys.stderr)
            return 2
        print(
            json.dumps(
                {
                    "firmware_id": payload["firmware_id"],
                    "rule_count": payload["policy"]["rule_count"],
                    "source_run_ids": payload["source_run_ids"],
                    "approval_status": payload["policy"]["approval_status"],
                },
                ensure_ascii=False,
                sort_keys=True,
            )
        )
        return 0
    if args.card:
        result = write_stability_card_bundle(
            args.run,
            args.out,
            threshold_path=args.thresholds,
        )
        bundle = result["stability"]
    else:
        bundle = write_stability_bundle(
            args.run,
            args.out,
            threshold_path=args.thresholds,
        )
    print(json.dumps(bundle["checks"], ensure_ascii=False, sort_keys=True))
    return 0 if bundle["stable"] else 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
