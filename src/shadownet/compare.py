"""场景对比（SN-9）：同一固件在校园访客网与企业内网下的差异。

只读两份 `run.json`，输出确定性差异表：同样维度、同样顺序、不含时间戳，
两次运行只要输入相同，产出的表格逐字一致，可直接放进答辩材料。
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Sequence

__all__ = ["ComparisonRow", "compare_summaries", "load_summary", "render_markdown"]


@dataclass(frozen=True)
class ComparisonRow:
    dimension: str
    left: str
    right: str
    note: str = ""

    @property
    def differs(self) -> bool:
        return self.left != self.right


def load_summary(run_dir: str | Path) -> dict[str, Any]:
    path = Path(run_dir) / "run.json"
    if not path.is_file():
        raise FileNotFoundError(f"缺少 run.json: {path}")
    return json.loads(path.read_text(encoding="utf-8"))


def _policy_text(summary: dict[str, Any]) -> str:
    if "policy_rule_texts" not in summary:
        return "（归档缺少该字段）"
    rules = summary["policy_rule_texts"]
    if not rules:
        return "（无放行规则）"
    return "；".join(rules)


def _facts(summary: dict[str, Any]) -> dict[str, Any]:
    return summary.get("scenario_facts", {})


def _text(value: Any) -> str:
    if isinstance(value, bool):
        return "是" if value else "否"
    if isinstance(value, list):
        return "、".join(str(item) for item in value) or "（空）"
    if value is None:
        return "—"
    return str(value)


def compare_summaries(
    left: dict[str, Any], right: dict[str, Any]
) -> list[ComparisonRow]:
    left_facts, right_facts = _facts(left), _facts(right)
    rows: list[ComparisonRow] = [
        ComparisonRow("场景", _text(left.get("scenario")), _text(right.get("scenario"))),
        ComparisonRow("配置档位", _text(left.get("profile")), _text(right.get("profile"))),
        ComparisonRow(
            "出向默认动作",
            _text(left_facts.get("egress_default")),
            _text(right_facts.get("egress_default")),
            "校园宽松、企业收敛",
        ),
        ComparisonRow(
            "入向默认动作",
            _text(left_facts.get("ingress_default")),
            _text(right_facts.get("ingress_default")),
        ),
        ComparisonRow(
            "入向放行条数",
            _text(left_facts.get("ingress_rules")),
            _text(right_facts.get("ingress_rules")),
        ),
        ComparisonRow(
            "出向允许清单",
            _text(left_facts.get("egress_allow")),
            _text(right_facts.get("egress_allow")),
        ),
        ComparisonRow(
            "出向拒绝清单",
            _text(left_facts.get("egress_deny")),
            _text(right_facts.get("egress_deny")),
        ),
        ComparisonRow(
            "未登记域名处置",
            _text(left_facts.get("unknown_sink_action")),
            _text(right_facts.get("unknown_sink_action")),
            "同一条未知外联，两种场景结论不同",
        ),
        ComparisonRow(
            "保障度下限",
            _text(left_facts.get("assurance_min")),
            _text(right_facts.get("assurance_min")),
        ),
        ComparisonRow(
            "必检项",
            _text(left_facts.get("required_checks")),
            _text(right_facts.get("required_checks")),
        ),
    ]
    left_decision = left.get("decision")
    right_decision = right.get("decision")
    for key, label in (("verdict", "判定"), ("confidence", "置信度"), ("exposure", "敞口")):
        if not isinstance(left_decision, dict) or not isinstance(right_decision, dict):
            rows.append(ComparisonRow(label, "（归档缺少该字段）", "（归档缺少该字段）"))
            continue
        left_value = left_decision.get(key)
        right_value = right_decision.get(key)
        if isinstance(left_value, float):
            left_value = round(left_value, 3)
        if isinstance(right_value, float):
            right_value = round(right_value, 3)
        rows.append(ComparisonRow(label, _text(left_value), _text(right_value)))
    rows.append(
        ComparisonRow(
            "运行时证据条数",
            _text(left.get("evidence")),
            _text(right.get("evidence")),
        )
    )
    rows.append(
        ComparisonRow(
            "判定依据",
            _text(left.get("decision_basis")),
            _text(right.get("decision_basis")),
            "stub 自测流量不作设备结论",
        )
    )
    rows.append(
        ComparisonRow(
            "放行规则",
            _policy_text(left),
            _policy_text(right),
            "同一固件，两场景可放行的端点不同",
        )
    )
    rows.append(
        ComparisonRow(
            "策略规则条数",
            _text(left.get("policy_rules")),
            _text(right.get("policy_rules")),
            "条数随场景放行清单变化",
        )
    )
    if "scenario_facts" not in left or "scenario_facts" not in right:
        rows.append(
            ComparisonRow(
                "归档字段",
                "完整" if "scenario_facts" in left else "缺少 scenario_facts",
                "完整" if "scenario_facts" in right else "缺少 scenario_facts",
                "旧版 run.json 缺字段时按空值对比",
            )
        )
    return rows


def render_markdown(
    rows: Sequence[ComparisonRow], left_name: str, right_name: str
) -> str:
    lines = [
        "# 场景对比：同一固件，两种接入环境",
        "",
        f"| 维度 | {left_name} | {right_name} | 是否不同 | 说明 |",
        "|---|---|---|---|---|",
    ]
    for row in rows:
        mark = "**是**" if row.differs else "否"
        lines.append(
            f"| {row.dimension} | {row.left} | {row.right} | {mark} | {row.note or ''} |"
        )
    differ = sum(1 for row in rows if row.differs)
    lines += [
        "",
        f"共 {len(rows)} 个维度，其中 **{differ}** 个不同。",
        "",
        "> 口径：本表只读两次运行的 `run.json`，不含时间戳；输入相同则输出逐字一致。",
        "",
    ]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(prog="shadownet.compare", description="对比两次运行")
    parser.add_argument("--left", required=True, help="左侧运行目录（含 run.json）")
    parser.add_argument("--right", required=True)
    parser.add_argument("--out", default=None, help="输出 Markdown 路径")
    args = parser.parse_args(argv)

    rows = compare_summaries(load_summary(args.left), load_summary(args.right))
    left_name = _text(load_summary(args.left).get("scenario"))
    right_name = _text(load_summary(args.right).get("scenario"))
    text = render_markdown(rows, left_name, right_name)
    if args.out:
        target = Path(args.out)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8", newline="\n")
        print(f"written: {target}")
    else:
        print(text)
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
