"""影子网络命令行入口（SN-8）。

    python -m src.shadownet run --scenario configs/scenarios/campus.yaml \\
        --run-id demo-1 --mode dry-run
    sudo python3 -m src.shadownet run --scenario configs/scenarios/campus.yaml \\
        --run-id demo-2 --mode netns --firmware A2

退出码：0 成功 / 2 参数或配置错误 / 3 执行或清理失败。
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from src.shadownet.orchestrator import RunOptions, run, summarize_run

__all__ = ["build_parser", "main"]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="src.shadownet", description="固件入网体检 · 影子网络")
    sub = parser.add_subparsers(dest="command", required=True)
    item = sub.add_parser("run", help="跑一次场景体检")
    item.add_argument("--scenario", required=True, help="场景 YAML 路径")
    item.add_argument("--run-id", required=True)
    item.add_argument("--mode", default="dry-run", choices=["dry-run", "netns"])
    item.add_argument("--firmware", default=None, help="锚点 ID（如 A2），用于生成报告")
    item.add_argument("--capture-s", type=int, default=8)
    item.add_argument("--rounds", type=int, default=3, help="回放轮数")
    item.add_argument("--tap", default=None, help="FirmAE 已存在的 tap 网卡（走真设备模式）")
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
        help="MaaS 预计算的 ai_reviews.json；只允许删除被 reject 的 E3 候选",
    )
    item.add_argument("--out-root", default="materials/shadownet/runs")
    item.add_argument("--pcap-root", default="data/shadownet")

    cmp_item = sub.add_parser("compare", help="对比两次运行（场景差异表）")
    cmp_item.add_argument("--left", required=True, help="左侧运行目录（含 run.json）")
    cmp_item.add_argument("--right", required=True)
    cmp_item.add_argument("--out", default=None, help="输出 Markdown 路径")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "compare":
        from src.shadownet.compare import main as compare_main

        return compare_main(["--left", args.left, "--right", args.right, *(["--out", args.out] if args.out else [])])
    if args.command != "run":
        return 2
    scenario_path = Path(args.scenario)
    if not scenario_path.is_file():
        print(f"场景文件不存在: {scenario_path}", file=sys.stderr)
        return 2
    try:
        options = RunOptions(
            scenario_path=scenario_path,
            run_id=args.run_id,
            mode=args.mode,
            firmware_id=args.firmware,
            capture_s=args.capture_s,
            replay_rounds=args.rounds,
            tap=args.tap,
            static_evidence=(
                [Path(part) for part in args.static_evidence.split(",") if part.strip()]
                if args.static_evidence
                else None
            ),
            outcomes_path=Path(args.outcomes) if args.outcomes else None,
            ai_reviews_path=Path(args.ai_reviews) if args.ai_reviews else None,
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
