"""影子网络命令行入口（SN-8）。

    python -m src.shadownet run --scenario configs/scenarios/campus.yaml \\
        --run-id demo-1 --mode dry-run
    sudo python3 -m src.shadownet run --scenario configs/scenarios/campus.yaml \\
        --run-id demo-2 --mode netns --firmware A2
    sudo python3 -m src.shadownet topology --scenario configs/scenarios/enterprise.yaml \\
        --run-id p0-04 --execute

退出码：0 成功 / 2 参数或配置错误 / 3 执行或清理失败。
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

__all__ = ["build_parser", "main"]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="src.shadownet", description="固件入网体检 · 影子网络")
    sub = parser.add_subparsers(dest="command", required=True)
    item = sub.add_parser("run", help="跑一次场景体检")
    item.add_argument("--scenario", required=True, help="场景 YAML 路径")
    item.add_argument("--run-id", required=True)
    item.add_argument("--mode", default="dry-run", choices=["dry-run", "netns"])
    item.add_argument(
        "--topology",
        default="single_veth",
        choices=["single_veth", "routed_vlan"],
        help="single_veth 为默认 stub；routed_vlan 为 P0-04 路由/VLAN forward 模式",
    )
    item.add_argument("--firmware", default=None, help="锚点 ID（如 A2），用于生成报告")
    item.add_argument("--capture-s", type=int, default=8)
    item.add_argument(
        "--no-dhcp",
        dest="dhcp",
        action="store_false",
        default=True,
        help="关闭 DHCP，仅保留 DNS/NTP 假服务，用于静态 IPv4 场景",
    )
    item.add_argument("--rounds", type=int, default=3, help="回放轮数")
    item.add_argument("--tap", default=None, help="FirmAE 已存在的 tap 网卡（走真设备模式）")
    item.add_argument(
        "--firmware-vlan",
        type=int,
        default=None,
        help="FirmAE tap 的 802.1Q VLAN ID；用于 DIR-825E 等带标签设备",
    )
    item.add_argument(
        "--fault-profile",
        default=None,
        help=(
            "单个受控故障，如 dns-nxdomain:update.vendor.example、"
            "ntp-offset:31536000 或 wan-down-up:10；每个 run 只允许一个"
        ),
    )
    item.add_argument(
        "--service-fault",
        default=None,
        help=(
            "单个允许端点服务异常，如 https-status:503、tls-cert-invalid、"
            "tls-reset、http-malformed 或 https-unreachable；不得与 "
            "--fault-profile 同时使用"
        ),
    )
    item.add_argument(
        "--static-evidence",
        default=None,
        help="静态/历史证据 JSON，多个文件用逗号分隔，与运行时证据合并判定",
    )
    item.add_argument(
        "--outcomes",
        default=None,
        help="严格负向探针生成的 outcomes.json；pass 必须由它提供 9 项 clear",
    )
    item.add_argument(
        "--ai-reviews",
        default=None,
        help="MaaS 预计算的 ai_reviews.json；默认只生成 E3 删除建议",
    )
    item.add_argument(
        "--ai-approvals",
        default=None,
        help="人工批准文件；只有列出的 AI 建议 E3 才会被删除",
    )
    item.add_argument("--out-root", default="materials/shadownet/runs")
    item.add_argument("--pcap-root", default="data/shadownet")

    topo_item = sub.add_parser(
        "topology", help="生成或执行最小 L3 forward 拓扑（仅 Linux root/WSL netns）"
    )
    topo_item.add_argument("--scenario", required=True)
    topo_item.add_argument("--run-id", required=True)
    topo_item.add_argument("--out-root", default="materials/shadownet/topology")
    topo_item.add_argument(
        "--execute",
        action="store_true",
        help="真实创建 netns/nft 并验证；缺省只生成计划",
    )

    stability_item = sub.add_parser(
        "stability",
        help="分析至少三个独立重置的端点、策略和关键服务稳定性",
    )
    stability_item.add_argument(
        "--run",
        action="append",
        required=True,
        help="单个运行目录（含 run.json/flows.jsonl），重复传入至少三次",
    )
    stability_item.add_argument("--out", required=True)
    stability_item.add_argument(
        "--thresholds",
        default="configs/shadownet/stability.yaml",
    )
    stability_item.add_argument(
        "--card",
        action="store_true",
        help="同时生成稳定性场景卡 card-run.json",
    )
    stability_item.add_argument(
        "--policy-consensus",
        action="store_true",
        help="从三次独立重置生成运行期策略共识包",
    )
    stability_item.add_argument("--firmware-id", default=None)
    stability_item.add_argument("--rollback-ref", default=None)
    stability_item.add_argument("--lease-hours", type=int, default=24)
    stability_item.add_argument("--generated-at", default=None)

    cmp_item = sub.add_parser("compare", help="对比两次运行（场景差异表）")
    cmp_item.add_argument("--left", required=True, help="左侧运行目录（含 run.json）")
    cmp_item.add_argument("--right", required=True)
    cmp_item.add_argument("--out", default=None, help="输出 Markdown 路径")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "topology":
        from src.shadownet.topology import main as topology_main

        if args.execute:
            return topology_main(
                [
                    "run",
                    "--scenario",
                    args.scenario,
                    "--run-id",
                    args.run_id,
                    "--out-root",
                    args.out_root,
                ]
            )
        return topology_main(
            [
                "plan",
                "--scenario",
                args.scenario,
                "--run-id",
                args.run_id,
                "--out-root",
                args.out_root,
            ]
        )
    if args.command == "compare":
        from src.shadownet.compare import main as compare_main

        return compare_main(["--left", args.left, "--right", args.right, *(["--out", args.out] if args.out else [])])
    if args.command == "stability":
        from src.shadownet.stability import main as stability_main

        if args.policy_consensus and (
            not args.firmware_id or not args.rollback_ref
        ):
            print(
                "--policy-consensus 需要 --firmware-id 和 --rollback-ref",
                file=sys.stderr,
            )
            return 2
        return stability_main(
            [
                *sum((["--run", item] for item in args.run), []),
                "--out",
                args.out,
                "--thresholds",
                args.thresholds,
                *(["--card"] if args.card else []),
                *(
                    [
                        "--policy-consensus",
                        "--firmware-id",
                        args.firmware_id,
                        "--rollback-ref",
                        args.rollback_ref,
                        "--lease-hours",
                        str(args.lease_hours),
                    ]
                    if args.policy_consensus
                    else []
                ),
                *(
                    ["--generated-at", args.generated_at]
                    if args.generated_at
                    else []
                ),
            ]
        )
    if args.command != "run":
        return 2
    from src.shadownet.orchestrator import RunOptions, run, summarize_run

    scenario_path = Path(args.scenario)
    if not scenario_path.is_file():
        print(f"场景文件不存在: {scenario_path}", file=sys.stderr)
        return 2
    try:
        options = RunOptions(
            scenario_path=scenario_path,
            run_id=args.run_id,
            mode=args.mode,
            topology=args.topology,
            firmware_id=args.firmware,
            capture_s=args.capture_s,
            dhcp=args.dhcp,
            replay_rounds=args.rounds,
            tap=args.tap,
            firmware_vlan=args.firmware_vlan,
            fault_profile=args.fault_profile,
            service_fault=args.service_fault,
            static_evidence=(
                [Path(part) for part in args.static_evidence.split(",") if part.strip()]
                if args.static_evidence
                else None
            ),
            outcomes_path=Path(args.outcomes) if args.outcomes else None,
            ai_reviews_path=Path(args.ai_reviews) if args.ai_reviews else None,
            ai_approvals_path=Path(args.ai_approvals) if args.ai_approvals else None,
            out_root=Path(args.out_root),
            pcap_root=Path(args.pcap_root),
        )
        summary = run(options)
    except (ValueError, FileNotFoundError) as exc:
        print(f"配置错误: {exc}", file=sys.stderr)
        return 2
    for line in summarize_run(summary):
        print(line)
    if not summary.get("ok", False):
        print(f"执行失败: {summary.get('error')}", file=sys.stderr)
        return 3
    print(f"artifacts: {summary.get('artifacts', {})}")
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
