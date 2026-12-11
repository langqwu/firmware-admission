"""执行 planner 生成的 routed_vlan 计划并形成 P0-04 运行期证据。

规划真值只在 ``planner.py``：本模块负责隔离执行、重复 apply/rollback、
forward 计数读取和残留检查。stub/dry-run 结果不会被标成真实转发。
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

from src.shadownet.enforce import parse_nft_counters
from src.shadownet.executor import SubprocessRunner, execute_plan
from src.shadownet.model import CommandPlan, CommandResult, PlannedCommand, Scenario
from src.shadownet.planner import LogicalPlan, build_command_plan, build_logical_plan
from src.shadownet.scenario import load_scenario

__all__ = [
    "main",
    "run_topology",
]


def _write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )


def _result(result: CommandResult) -> dict[str, Any]:
    return result.to_dict()


def _plan(scenario: Scenario, run_id: str, out: Path) -> tuple[LogicalPlan, CommandPlan]:
    logical = build_logical_plan(
        scenario,
        run_id,
        pcap_path=out / "forward.pcap",
        topology="routed_vlan",
    )
    plan = build_command_plan(
        scenario,
        run_id,
        pcap_path=out / "forward.pcap",
        topology="routed_vlan",
    )
    if logical.routed_topology is None:
        raise ValueError("planner 未生成 routed_topology")
    return logical, plan


def _protocol_checks(
    scenario: Scenario,
    by_id: dict[str, CommandResult],
    counters: dict[str, dict[str, int]],
) -> dict[str, bool]:
    kinds = {service.kind for service in scenario.services}
    checks: dict[str, bool] = {}
    for kind in ("rtsp", "onvif", "mqtt"):
        if kind not in kinds:
            continue
        probe_id = (
            "probe-forward-allow-east-west"
            if kind == "rtsp"
            else f"probe-forward-allow-{kind}"
        )
        counter_name = "allow-east-west" if kind == "rtsp" else f"allow-{kind}"
        deny_id = f"probe-forward-deny-{kind}-management"
        deny_counter = f"deny-{kind}-management"
        checks[f"allow_{kind}"] = bool(
            by_id.get(probe_id) and by_id[probe_id].returncode == 0
        )
        checks[f"deny_{kind}_management"] = bool(
            by_id.get(deny_id) and by_id[deny_id].returncode == 0
        )
        checks[f"allow_{kind}_counter"] = (
            counters.get(counter_name, {}).get("packets", 0) > 0
        )
        checks[f"deny_{kind}_counter"] = (
            counters.get(deny_counter, {}).get("packets", 0) > 0
        )
    return checks


def _preclean(logical: LogicalPlan) -> CommandResult:
    topology = logical.routed_topology
    assert topology is not None
    namespaces = (
        topology.namespace,
        topology.router_namespace,
        topology.service_namespace,
        topology.management_namespace,
        topology.nvr_namespace,
    )
    ifaces = (
        topology.guest_iface,
        topology.router_guest_iface,
        topology.bridge_iface,
        topology.vlan_iface,
        topology.service_router_iface,
        topology.service_iface,
        topology.management_router_iface,
        topology.management_iface,
        topology.nvr_router_iface,
        topology.nvr_iface,
    )
    script = " ; ".join(
        [
            *(f"ip netns del {name} 2>/dev/null || true" for name in namespaces),
            *(f"ip link del {name} 2>/dev/null || true" for name in ifaces),
        ]
    )
    return SubprocessRunner().run(
        PlannedCommand(
            id="topology-preclean",
            argv=("sh", "-c", script),
            timeout_s=15,
        )
    )


def run_topology(
    scenario: Scenario,
    run_id: str,
    *,
    out_dir: str | Path,
    cycles: int = 2,
) -> dict[str, Any]:
    """执行同一计划多轮；每轮结束和再次回滚都必须零残留。"""
    if cycles < 1:
        raise ValueError("cycles 必须 >= 1")
    out = Path(out_dir)
    logical, plan = _plan(scenario, run_id, out)
    topology = logical.routed_topology
    assert topology is not None
    _write_json(out / "plan.json", plan.to_dict())

    runner = SubprocessRunner()
    cycle_payloads: list[dict[str, Any]] = []
    counters: dict[str, dict[str, int]] = {}
    for cycle in range(1, cycles + 1):
        preclean = _preclean(logical)
        execution = execute_plan(plan, runner)
        by_id = {item.id: item for item in execution.results}
        counter_result = by_id.get("forward-counters")
        if counter_result is not None and counter_result.returncode == 0:
            try:
                counters = parse_nft_counters(counter_result.stdout)
            except (TypeError, ValueError, KeyError):
                counters = {}
        second_rollback = [runner.run(command) for command in reversed(plan.teardown)]
        residual = next(
            (
                item
                for item in execution.teardown_results
                if item.id == "td-residual-check"
            ),
            None,
        )
        background_ids = {
            "capture",
            "dnsmasq",
            "sink-https-update",
            "sink-https-cloud",
            "sink-management-ssh",
            "sink-nvr-rtsp",
            "sink-rtsp",
            "sink-onvif",
            "sink-mqtt",
        }
        background_ids &= set(by_id)
        background_stops = [
            item for item in execution.teardown_results if item.id in background_ids
        ]
        pcap = out / "forward.pcap"
        checks = {
            "preclean": preclean.returncode == 0,
            "execution_ok": execution.ok,
            "allow_update": bool(
                by_id.get("probe-forward-allow-update")
                and by_id["probe-forward-allow-update"].returncode == 0
            ),
            "allow_east_west": bool(
                by_id.get("probe-forward-allow-east-west")
                and by_id["probe-forward-allow-east-west"].returncode == 0
            ),
            "deny_cloud": bool(
                by_id.get("probe-forward-deny-cloud")
                and by_id["probe-forward-deny-cloud"].returncode == 0
                and "blocked"
                in (by_id["probe-forward-deny-cloud"].stdout or "").lower()
            ),
            "deny_management": bool(
                by_id.get("probe-forward-deny-management")
                and by_id["probe-forward-deny-management"].returncode == 0
            ),
            "router_dns": bool(
                by_id.get("router-dns-check")
                and by_id["router-dns-check"].returncode == 0
            ),
            "services_clean_stop": len(background_stops) == len(background_ids)
            and all(item.returncode == 0 for item in background_stops),
            "allow_forward_counter": counters.get("allow-update", {}).get("packets", 0) > 0,
            "deny_forward_counter": counters.get("deny-management", {}).get("packets", 0) > 0,
            "east_west_counter": counters.get("allow-east-west", {}).get("packets", 0) > 0,
            "residue_zero": bool(
                residual
                and residual.returncode == 0
                and "residual=0" in (residual.stdout or "")
            ),
            "rollback_repeatable": all(item.returncode == 0 for item in second_rollback),
            "pcap_nonempty": pcap.is_file() and pcap.stat().st_size > 24,
        }
        checks.update(_protocol_checks(scenario, by_id, counters))
        cycle_payloads.append(
            {
                "cycle": cycle,
                "ok": all(checks.values()),
                "checks": checks,
                "preclean": _result(preclean),
                "execution": execution.to_dict(),
                "second_rollback": [_result(item) for item in second_rollback],
            }
        )

    checks = {
        name: all(cycle["checks"][name] for cycle in cycle_payloads)
        for name in cycle_payloads[0]["checks"]
    }
    passed = all(checks.values())
    pcap = out / "forward.pcap"
    payload = {
        "status": "PASS" if passed else "FAIL",
        "mode": "netns-l3-forward",
        "evidence_eligible": passed,
        "evidence_class": "runtime-forward" if passed else None,
        "run_id": run_id,
        "topology": logical.to_dict(),
        "checks": checks,
        "counters": counters,
        "pcap": {
            "path": pcap.as_posix(),
            "bytes": pcap.stat().st_size if pcap.is_file() else 0,
        },
        "cycles": cycle_payloads,
    }
    _write_json(out / "evidence.json", payload)
    _write_json(out / "nft-counters.json", counters)
    lines = [
        "# P0-04 真实 forward 验证",
        "",
        f"- 状态：**{payload['status']}**",
        "- 模式：`netns-l3-forward`（不是 stub/dry-run）",
        f"- 运行：`{run_id}`",
        f"- 周期：{cycles}",
        f"- pcap：`{payload['pcap']['path']}`（{payload['pcap']['bytes']} bytes）",
        "",
        "| 检查 | 结果 |",
        "|---|---|",
        *[
            f"| {name} | {'PASS' if value else 'FAIL'} |"
            for name, value in checks.items()
        ],
        "",
        "## forward 计数",
        "",
        "```json",
        json.dumps(counters, ensure_ascii=False, indent=2),
        "```",
    ]
    (out / "summary.md").write_text(
        "\n".join(lines) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    manifest_names = (
        "forward.pcap",
        "nft-counters.json",
        "plan.json",
        "evidence.json",
        "summary.md",
    )
    manifest_text = "".join(
        f"{hashlib.sha256((out / name).read_bytes()).hexdigest()}  {name}\n"
        for name in manifest_names
        if (out / name).is_file()
    )
    (out / "manifest.sha256").write_text(
        manifest_text,
        encoding="utf-8",
        newline="\n",
    )
    return payload


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="src.shadownet.topology")
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("plan", "run"):
        item = sub.add_parser(name)
        item.add_argument("--scenario", required=True)
        item.add_argument("--run-id", required=True)
        item.add_argument("--out-root", default="materials/shadownet/topology")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    scenario = load_scenario(args.scenario)
    out = Path(args.out_root) / args.run_id
    if args.command == "plan":
        _logical_value, plan = _plan(scenario, args.run_id, out)
        _write_json(out / "plan.json", plan.to_dict())
        print((out / "plan.json").as_posix())
        return 0
    payload = run_topology(scenario, args.run_id, out_dir=out)
    print(json.dumps(payload["checks"], ensure_ascii=False, sort_keys=True))
    return 0 if payload["status"] == "PASS" else 1


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
