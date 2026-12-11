"""一条命令跑完整条影子网络流水线（SN-8）。

流程：场景 → 计划（含策略）→ 建网/起服务/抓包 → 回放 → 解析 flows → 证据 →
判定 → 策略 → 报告 → 产物落盘。

dry-run 只落计划，不产证据（`evidence_eligible=false`）：没有真实抓包就没有 E1/E2，
这一点必须显式写在 run.json 里，避免把“计划跑通”当成“体检通过”。
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

from src.config import ANCHORS_PATH, load_yaml
from src.ai_review import (
    apply_ai_reviews,
    load_approved_review_ids,
    load_review_results,
)
from src.exposure import assess_exposure, load_checks
from src.outcomes import ProbeOutcome, load_outcomes
from src.policy import build_policy, endpoints_from_evidence
from src.report import build_report, decision_from_exposure, render_markdown
from src.schema import Evidence, Firmware
from src.shadownet.capture import flows_from_pcap, summarize, write_flows
from src.shadownet.enforce import (
    evaluate_replay,
    parse_nft_counters,
    plan_with_policy,
    replay_commands,
    replay_observations,
)
from src.shadownet.evidence_map import evidence_from_flows, load_mapping
from src.shadownet.executor import ProcessHandle, Runner, SubprocessRunner, TeardownStack
from src.shadownet.model import CommandPlan, ExecutionResult, PlannedCommand
from src.shadownet.planner import build_command_plan, build_logical_plan
from src.shadownet.scenario import load_scenario

__all__ = [
    "DEFAULT_OUT_ROOT",
    "DEFAULT_PCAP_ROOT",
    "RunOptions",
    "firmware_from_anchors",
    "run",
]

DEFAULT_OUT_ROOT = Path("materials/shadownet/runs")
DEFAULT_PCAP_ROOT = Path("data/shadownet")


@dataclass(frozen=True)
class RunOptions:
    scenario_path: Path
    run_id: str
    mode: str = "dry-run"
    topology: str = "single_veth"
    firmware_id: str | None = None
    capture_s: int = 8
    dhcp: bool = True
    replay_rounds: int = 3
    tap: str | None = None
    firmware_vlan: int | None = None
    fault_profile: str | None = None
    service_fault: str | None = None
    static_evidence: Sequence[Path] | Path | None = None
    outcomes_path: Path | None = None
    ai_reviews_path: Path | None = None
    ai_approvals_path: Path | None = None
    out_root: Path = DEFAULT_OUT_ROOT
    pcap_root: Path = DEFAULT_PCAP_ROOT

    def __post_init__(self) -> None:
        if self.mode not in {"dry-run", "netns"}:
            raise ValueError(f"mode 只接受 dry-run/netns，收到 {self.mode!r}")
        if self.topology not in {"single_veth", "routed_vlan"}:
            raise ValueError(
                "topology 只接受 single_veth/routed_vlan，"
                f"收到 {self.topology!r}"
            )
        if self.ai_approvals_path and not self.ai_reviews_path:
            raise ValueError("ai_approvals_path 必须与 ai_reviews_path 同时提供")


def firmware_from_anchors(anchor_id: str, path: str | Path = ANCHORS_PATH) -> Firmware | None:
    """从锚点库取固件元数据；sha256 留空表示本机未采集，不编造。"""
    for item in load_yaml(Path(path)).get("anchors", []):
        if str(item.get("id")) != anchor_id:
            continue
        return Firmware(
            id=anchor_id,
            vendor=str(item.get("vendor", "")),
            model=str(item.get("model", "")),
            version=str(item.get("firmware", "")),
            sha256="",
            source_url=str(item.get("download", "")),
            family=item.get("family"),
        )
    return None


def _decision_basis(device_tap: bool, options: RunOptions) -> str:
    if not device_tap:
        return "stub-self-test"
    basis = "static+runtime" if options.static_evidence else "device-tap"
    if options.ai_reviews_path:
        basis += (
            "+ai-advisory+human-approved"
            if options.ai_approvals_path
            else "+ai-advisory"
        )
    return basis


def _write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")
    return path


def _dump(path: Path, payload: Any) -> Path:
    return _write(path, json.dumps(payload, ensure_ascii=False, indent=2) + "\n")


def _verification_log(path: Path, payload: dict[str, Any]) -> Path:
    row = {
        "ts": datetime.now(timezone.utc).isoformat(),
        "event": "shadownet.verify",
        **payload,
    }
    return _write(
        path,
        json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n",
    )


def _stub_address_conflict(logical: Any) -> str | None:
    """stub 模式下 host_ip 若已被别的网卡占用（典型是 FirmAE 遗留的 tap），
    dnsmasq 会绑到那张网卡上，设备查询永远收不到应答。"""
    import shutil
    import subprocess

    if logical.namespace is None or shutil.which("ip") is None:
        return None
    try:
        text = subprocess.run(
            ["ip", "-o", "-4", "addr", "show"], capture_output=True, text=True, timeout=10
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 4 or "inet" not in parts:
            continue
        if not parts[parts.index("inet") + 1].startswith(f"{logical.host_ip}/"):
            continue
        iface = parts[1].rstrip(":")
        if iface != logical.host_iface:
            return f"{logical.host_ip} 已被 {iface} 占用（FirmAE tap 未停？）"
    return None


def _prepare(options: RunOptions) -> tuple[Any, Any, Path, Path]:
    scenario = load_scenario(options.scenario_path)
    pcap = Path(options.pcap_root) / options.run_id / "capture.pcap"
    out_dir = Path(options.out_root) / options.run_id
    logical = build_logical_plan(
        scenario,
        options.run_id,
        tap=options.tap,
        firmware_vlan=options.firmware_vlan,
        pcap_path=pcap,
        topology=options.topology,
        fault_profile=options.fault_profile,
        service_fault=options.service_fault,
    )
    plan = build_command_plan(
        scenario,
        options.run_id,
        tap=options.tap,
        firmware_vlan=options.firmware_vlan,
        pcap_path=pcap,
        topology=options.topology,
        fault_profile=options.fault_profile,
        service_fault=options.service_fault,
        capture_s=options.capture_s,
        dhcp=options.dhcp,
    )
    if logical.mode == "stub" and options.topology == "single_veth":
        conflict = _stub_address_conflict(logical)
        if conflict:
            raise ValueError(f"地址冲突：{conflict}；请先停掉 FirmAE 或改用 --tap")
        plan = plan_with_policy(plan, logical)
    return scenario, logical, plan, out_dir


def _routed_verify(
    execution: ExecutionResult,
    plan: CommandPlan,
    results: Sequence[Any],
    teardown_results: Sequence[Any],
    counters: dict[str, dict[str, int]],
) -> dict[str, Any]:
    by_id = {item.id: item for item in results}
    stopped = {item.id: item for item in teardown_results}
    dry_run = all(
        getattr(item, "dry_run", False)
        for item in (*results, *teardown_results)
    )

    def succeeded(command_id: str) -> bool:
        item = by_id.get(command_id)
        return bool(
            item
            and item.returncode == 0
            and not getattr(item, "dry_run", False)
        )

    deny_cloud = by_id.get("probe-forward-deny-cloud")
    residual = stopped.get("td-residual-check")
    fault = plan.metadata.get("fault_profile") or {}
    fault_kind = fault.get("kind")
    service_fault = plan.metadata.get("service_fault") or {}
    service_fault_kind = service_fault.get("kind")
    fault_injected = (
        succeeded("fault-check")
        if fault_kind in {
            "dns-nxdomain",
            "dns-timeout",
            "dns-wrong-a",
            "dns-rebind",
            "ntp-sync",
            "ntp-offset",
            "ntp-timeout",
        }
        else (
            all(
                succeeded(command_id)
                for command_id in (
                    "fault-wan-down",
                    "fault-wan-disconnected",
                    "fault-wan-up",
                )
            )
            if fault_kind == "wan-down-up"
            else True
        )
    )
    checks = {
        "router_dns": (
            succeeded("fault-check")
            if fault_kind in {
                "dns-nxdomain",
                "dns-timeout",
                "dns-wrong-a",
                "dns-rebind",
            }
            else succeeded("router-dns-check")
        ),
        "allow_update": (
            succeeded("service-fault-check")
            if service_fault_kind
            else succeeded("probe-forward-allow-update")
        ),
        "deny_cloud": succeeded("probe-forward-deny-cloud")
        and "blocked" in (getattr(deny_cloud, "stdout", "") or "").lower(),
        "deny_management": succeeded("probe-forward-deny-management"),
        "allow_east_west": succeeded("probe-forward-allow-east-west"),
        "allow_update_counter": counters.get("allow-update", {}).get("packets", 0)
        > 0,
        "deny_cloud_counter": counters.get("deny-cloud", {}).get("packets", 0) > 0,
        "deny_management_counter": counters.get("deny-management", {}).get(
            "packets", 0
        )
        > 0,
        "allow_east_west_counter": counters.get("allow-east-west", {}).get(
            "packets", 0
        )
        > 0,
        "residual_zero": bool(
            residual
            and residual.returncode == 0
            and not getattr(residual, "dry_run", False)
            and "residual=0" in (residual.stdout or "")
        ),
    }
    if fault_kind:
        checks["fault_injected"] = fault_injected
    if service_fault_kind:
        checks["service_fault_observed"] = succeeded("service-fault-check")
    verified = execution.ok and not dry_run and all(checks.values())
    status = "PASS" if verified else ("NOT_RUN" if dry_run else "FAIL")
    return {
        "schema": "shadownet.routed-verify/1",
        "topology": plan.metadata.get("topology"),
        "fault_profile": fault or None,
        "service_fault": service_fault or None,
        "status": status,
        "execution_ok": execution.ok,
        "evidence_eligible": verified,
        "checks": checks,
        "counters": counters,
    }


def _execute(
    plan: CommandPlan, runner: Runner, options: RunOptions, logical: Any
) -> tuple[
    ExecutionResult,
    list[dict[str, Any]],
    dict[str, dict[str, int]],
    dict[str, Any] | None,
]:
    """按顺序执行；后台进程登记到清理栈，无论成败都回滚。"""
    stack = TeardownStack(plan.teardown)
    results: list[Any] = []
    handles: list[Any] = []
    teardown_results: list[Any] = []
    ok, error = True, None
    failures: list[str] = []
    try:
        for command in plan.commands:
            if command.kind == "background":
                handle = runner.spawn(command)
                stack.register_handle(handle)
                handles.append(handle)
                continue
            result = runner.run(command)
            results.append(result)
            if command.id == "sink-ready":
                # 端口被旧进程占着时，新起的服务会秒退，而门禁仍可能连上旧进程；
                # 只有看句柄才知道“应答我的其实不是本次起的服务”。
                for handle in handles:
                    if not isinstance(handle, ProcessHandle) or handle.dry_run:
                        continue
                    if handle.alive():
                        continue
                    code = handle.process.returncode if handle.process is not None else None
                    failures.append(f"{handle.id}(后台进程已退出, rc={code})")
            if result.returncode != 0:
                # 继续跑完：单条 probe 失败不该让整次运行没有任何产物
                detail = (result.stderr or result.stdout or "").strip().splitlines()
                tail = detail[-1][:120] if detail else ""
                failures.append(
                    f"{command.id}(rc={result.returncode}{', ' + tail if tail else ''})"
                )
        for handle in handles:
            if (
                isinstance(handle, ProcessHandle)
                and not handle.dry_run
                and handle.process is not None
                and not handle.alive()
            ):
                code = handle.process.returncode if handle.process is not None else None
                failures.append(f"{handle.id}(后台进程已退出, rc={code})")
        if failures:
            ok, error = False, "执行失败: " + "；".join(failures[:3])
        if ok and logical.topology != "routed_vlan":
            time.sleep(options.capture_s)
            if logical.namespace is None:
                # firmae 模式没有 netns，回放只能从宿主发，测不到设备行为 → 不做
                observations, counters = [], {}
            else:
                ok, error, observations, counters = _replay(plan, runner, options, logical)
        else:
            observations, counters = [], {}
    finally:
        teardown_results = stack.run_all(runner)
        for item in teardown_results:
            if getattr(item, "returncode", 0) != 0:
                ok = False
                msg = f"清理失败: {item.id}(rc={item.returncode})"
                error = f"{error}；{msg}" if error else msg
    execution = ExecutionResult(
        run_id=plan.run_id,
        ok=ok,
        results=tuple(results),
        teardown_results=tuple(teardown_results),
        error=error,
    )
    verify = None
    if logical.topology == "routed_vlan":
        counter_result = next(
            (item for item in results if item.id == "forward-counters"),
            None,
        )
        if counter_result is not None and counter_result.returncode == 0:
            try:
                counters = parse_nft_counters(counter_result.stdout)
            except (TypeError, ValueError, KeyError):
                counters = {}
        verify = _routed_verify(
            execution,
            plan,
            results,
            teardown_results,
            counters,
        )
        if verify["status"] == "FAIL":
            execution = replace(
                execution,
                ok=False,
                error=(
                    f"{error}；routed_vlan 验证未通过"
                    if error
                    else "routed_vlan 验证未通过"
                ),
            )
    return execution, observations, counters, verify


def _replay(
    plan: CommandPlan, runner: Runner, options: RunOptions, logical: Any
) -> tuple[bool, str | None, list[dict[str, Any]], dict[str, dict[str, int]]]:
    commands = replay_commands(logical, rounds=options.replay_rounds)
    replayed = [runner.run(command) for command in commands]
    observations = replay_observations(commands, replayed)
    counters: dict[str, dict[str, int]] = {}
    probe = runner.run(
        PlannedCommand(
            id="nft-counters",
            argv=("nft", "-j", "list", "table", "inet", logical.nft_table),
            timeout_s=15,
        )
    )
    if probe.returncode == 0:
        try:
            counters = parse_nft_counters(probe.stdout)
        except (ValueError, KeyError):
            counters = {}
    return True, None, observations, counters


def _collect(
    options: RunOptions, logical: Any, out_dir: Path, pcap: Path, *, device_tap: bool
) -> dict[str, Any]:
    firmware = (
        firmware_from_anchors(options.firmware_id) if options.firmware_id else None
    )
    firmware_id = options.firmware_id or "runtime"
    artifacts: dict[str, str] = {}

    flows, flow_stats = flows_from_pcap(pcap) if pcap.exists() else ([], {"flows": 0})
    artifacts["flows"] = str(write_flows(flows, out_dir / "flows.jsonl"))
    artifacts["flows_summary"] = str(_dump(out_dir / "flows_summary.json", summarize(flows)))

    runtime_evidence, evidence_stats = evidence_from_flows(
        flows,
        load_mapping(),
        logical.scenario,
        firmware_id=firmware_id,
        run_id=options.run_id,
    )
    static_paths = options.static_evidence
    if isinstance(static_paths, (str, Path)):
        static_paths = [Path(static_paths)]
    static_evidence: list[Any] = []
    for item in static_paths or []:
        static_evidence.extend(_load_static(Path(item)))
    evidence = static_evidence + runtime_evidence
    if options.ai_reviews_path:
        reviews = load_review_results(options.ai_reviews_path)
        approved = (
            load_approved_review_ids(options.ai_approvals_path)
            if options.ai_approvals_path
            else []
        )
        evidence, removed, suggested = apply_ai_reviews(
            evidence,
            reviews,
            approved_rejections=approved,
        )
        artifacts["ai_review"] = str(
            _dump(
                out_dir / "ai_review.json",
                {
                    "reviews": len(reviews),
                    "accepted": sum(item.accepted for item in reviews),
                    "suggested_evidence_ids": suggested,
                    "approved_evidence_ids": approved,
                    "removed_evidence_ids": removed,
                },
            )
        )
    evidence_stats = {
        **evidence_stats,
        "static": sum(item in evidence for item in static_evidence),
        "runtime": sum(item in evidence for item in runtime_evidence),
        "suggested_by_ai": len(suggested) if options.ai_reviews_path else 0,
        "approved_by_human": len(approved) if options.ai_reviews_path else 0,
        "removed_after_human_approval": (
            len(static_evidence) + len(runtime_evidence) - len(evidence)
        ),
    }
    artifacts["evidence"] = str(
        _dump(out_dir / "evidence.json", [item.__dict__ for item in evidence])
    )

    outcome_map = None
    if options.outcomes_path:
        checks = load_checks()
        document = load_outcomes(
            options.outcomes_path,
            expected_codes={check.code for check in checks},
            require_complete=True,
        )
        if document.firmware_id != firmware_id:
            raise ValueError(
                f"outcomes.firmware_id={document.firmware_id!r} 与运行 {firmware_id!r} 不一致"
            )
        outcome_map = document.status_map()
        evidence_codes = {item.check_code for item in evidence}
        for code, outcome in list(outcome_map.items()):
            if outcome.status == "found" and code not in evidence_codes:
                outcome_map[code] = ProbeOutcome(
                    code,
                    "not_tested",
                    reason=f"AI 建议且经人工批准过滤后保留证据为 0：{outcome.raw_ref}",
                )
        document = replace(document, checks=outcome_map)
        artifacts["outcomes"] = str(_dump(out_dir / "outcomes.json", document.to_dict()))

    exposure = assess_exposure(
        evidence,
        load_checks(),
        outcome_map,
        assurance_min=logical.scenario.compliance.assurance_min,
    )
    decision = decision_from_exposure(firmware_id, evidence, exposure)
    artifacts["decision"] = str(_dump(out_dir / "decision.json", _decision_payload(decision)))

    endpoints = endpoints_from_evidence(evidence)
    policy = build_policy(
        firmware_id,
        endpoints,
        rollback_ref=f"nft delete table inet {logical.nft_table}",
    )
    artifacts["policy"] = str(_dump(out_dir / "policy.json", _policy_payload(policy)))

    if firmware is not None:
        report = build_report(firmware, decision, evidence, policy, exposure)
        text = render_markdown(report)
        if not device_tap:
            text = (
                "> **注意**：本次为 stub 自测流量（探测由本工具发出），"
                "判定仅用于验证流水线可用，不作为该设备的结论。\n\n" + text
            )
        artifacts["report"] = str(_write(out_dir / "report.md", text))

    return {
        "artifacts": artifacts,
        "flows": len(flows),
        "flow_stats": flow_stats,
        "evidence": len(evidence),
        "evidence_stats": evidence_stats,
        "ai_reviewed": bool(options.ai_reviews_path),
        "decision": _decision_payload(decision),
        "policy_rules": len(policy.rules),
        "policy_rule_texts": list(policy.rules),
        "endpoints": len(endpoints),
        "firmware": firmware.id if firmware else None,
    }


def _load_static(path: Path | None) -> list[Any]:
    """读静态证据 JSON（list 或 {"evidence": [...]}），供静态+运行时合并判定。"""
    if path is None:
        return []
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    items = data.get("evidence", []) if isinstance(data, dict) else data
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


def _decision_payload(decision: Any) -> dict[str, Any]:
    return {
        "firmware_id": decision.firmware_id,
        "verdict": decision.verdict.value,
        "confidence": decision.confidence,
        "exposure": decision.exposure,
        "reasons": list(decision.reasons),
        "evidence_ids": list(decision.evidence_ids),
    }


def _policy_payload(policy: Any) -> dict[str, Any]:
    return {
        "firmware_id": policy.firmware_id,
        "granularity": policy.granularity.value,
        "rule_format": policy.rule_format.value,
        "rules": list(policy.rules),
        "asn_fallback": policy.asn_fallback,
        "rollback_ref": policy.rollback_ref,
        "lease_expires_at": policy.lease_expires_at,
        "source_run_ids": list(policy.source_run_ids),
        "approval_status": policy.approval_status,
        "approval_ref": policy.approval_ref,
    }


def run(options: RunOptions, runner: Runner | None = None) -> dict[str, Any]:
    """执行一次体检；返回 run 摘要（同时写入 run.json / contract.json）。"""
    scenario, logical, plan, out_dir = _prepare(options)
    pcap = Path(options.pcap_root) / options.run_id / "capture.pcap"
    _dump(out_dir / "plan.json", plan.to_dict())
    _write(out_dir / "commands.txt", plan.render())

    # stub 里没有真设备：抓到的流量全是我们自己的探测，只能证明流水线通，
    # 不能当“设备行为”的证据。只有接真 tap（firmae）才够格计入判定。
    device_tap = logical.mode == "firmae"
    summary: dict[str, Any] = {
        "schema": "shadownet.run/2",
        "run_id": options.run_id,
        "mode": options.mode,
        "topology": options.topology,
        "executed": options.mode == "netns",
        "scenario": scenario.meta.id,
        "profile": scenario.meta.profile,
        "fault_profile": (
            logical.fault_profile.to_dict() if logical.fault_profile else None
        ),
        "service_fault": (
            logical.service_fault.to_dict() if logical.service_fault else None
        ),
        "evidence_eligible": device_tap,
        "decision_basis": _decision_basis(device_tap, options),
        "plan_commands": len(plan.commands),
        "scenario_facts": {
            "egress_default": scenario.egress_default,
            "ingress_default": scenario.ingress_default,
            "ingress_rules": len(scenario.ingress_rules),
            "egress_allow": len(scenario.egress_allow),
            "egress_deny": len(scenario.egress_deny),
            "assurance_min": scenario.compliance.assurance_min,
            "required_checks": list(scenario.compliance.required_checks),
            "unknown_sink_action": (
                "accept" if scenario.egress_default == "allow" else "drop"
            ),
        },
        "policy_table": logical.nft_table,
        "network_policy_verified": False,
    }

    if options.mode == "dry-run":
        from src.shadownet.executor import DryRunRunner

        # dry-run 不抓包，没必要等采集窗口
        result, observations, counters, verify = _execute(
            plan, DryRunRunner(), replace(options, capture_s=0), logical
        )
        summary.update(
            {
                "ok": result.ok,
                "degraded": not result.ok,
                "note": "dry-run 只验证计划可执行，不产生 E1/E2 证据",
                # 即使指定了 --tap，dry-run 也没有执行设备窗口；不能仅凭计划
                # 中的 tap 名称把计划写成设备证据。
                "evidence_eligible": False,
                "decision_basis": "none",
                "observations": observations,
                "verify": verify,
            }
        )
        _dump(out_dir / "run.json", summary)
        _dump(out_dir / "contract.json", _contract(summary, out_dir))
        return summary

    result, observations, counters, verify = _execute(
        plan, runner or SubprocessRunner(), options, logical
    )
    if observations:
        replay = evaluate_replay(observations).to_dict()
    elif not result.ok:
        replay = {"skipped": True, "reason": "前置步骤失败，未回放"}
    elif logical.namespace is None:
        replay = {"skipped": True, "reason": "firmae 模式无 netns，回放测不到设备行为"}
    elif options.topology == "routed_vlan":
        replay = {
            "skipped": True,
            "reason": "routed_vlan 使用 forward 探针，不执行 stub input 回放",
        }
    else:
        replay = {"skipped": True, "reason": "回放未产生观测"}
    summary.update(
        {
            "ok": result.ok,
            "degraded": not result.ok,
            "evidence_eligible": device_tap and result.ok,
            "error": result.error,
            "replay": replay,
            "observations": observations,
            "nft_counters": counters,
            "network_policy_verified": bool(
                verify and verify.get("evidence_eligible")
            ),
            "verify": verify,
        }
    )
    summary.update(_collect(options, logical, out_dir, pcap, device_tap=device_tap))
    verification_payload = {
        "run_id": options.run_id,
        "scenario": scenario.meta.id,
        "topology": options.topology,
        "fault_profile": summary.get("fault_profile"),
        "service_fault": summary.get("service_fault"),
        "device_tap": device_tap,
        "device_source": logical.guest_ip,
        "ok": summary["ok"],
        "network_policy_verified": summary["network_policy_verified"],
        "checks": (verify or {}).get("checks", {}),
        "counters": counters,
    }
    summary["artifacts"]["verification"] = str(
        _verification_log(out_dir / "verification.jsonl", verification_payload)
    )
    if verify is None:
        _dump(out_dir / "verify.json", {"replay": replay, "counters": counters})
    else:
        _dump(
            out_dir / "verify.json",
            {**verify, "replay": replay, "teardown_results": [
                item.to_dict() for item in result.teardown_results
            ]},
        )
    _dump(out_dir / "run.json", summary)
    _dump(out_dir / "contract.json", _contract(summary, out_dir))
    return summary


def _contract(summary: dict[str, Any], out_dir: Path) -> dict[str, Any]:
    """给云端编排用的最小契约：赛后接 AgentArts 只需读这一份。"""
    return {
        "schema": "shadownet.contract/1",
        "run_id": summary["run_id"],
        "scenario": summary["scenario"],
        "evidence_eligible": summary["evidence_eligible"],
        "degraded": summary.get("degraded", False),
        "topology": summary.get("topology"),
        "fault_profile": summary.get("fault_profile"),
        "service_fault": summary.get("service_fault"),
        "artifacts": summary.get("artifacts", {}),
        "verdict": summary.get("decision", {}).get("verdict"),
        "network_policy_verified": summary.get("network_policy_verified", False),
        "out_dir": str(out_dir),
    }


def summarize_run(summary: dict[str, Any]) -> Sequence[str]:
    lines = [
        f"run_id={summary['run_id']} mode={summary['mode']} scenario={summary['scenario']}",
        f"ok={summary.get('ok')} degraded={summary.get('degraded')} "
        f"evidence_eligible={summary['evidence_eligible']}",
    ]
    if "decision" in summary:
        lines.append(
            "verdict={} exposure={}".format(
                summary["decision"]["verdict"], summary["decision"]["exposure"]
            )
        )
    replay = summary.get("replay") or {}
    if "false_block_rate" in replay:
        lines.append(
            "false_block_rate={} miss_rate={}".format(
                replay["false_block_rate"], replay["miss_rate"]
            )
        )
    elif replay.get("skipped"):
        lines.append(f"replay=skipped（{replay.get('reason', '未说明原因')}）")
    return lines
