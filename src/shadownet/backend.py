"""Dry-run 后端（SN-2）：只落计划与执行记录，不触碰真实网络。"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from src.shadownet.executor import DryRunRunner, execute_plan
from src.shadownet.model import CommandPlan, ExecutionResult

__all__ = ["DryRunBackend"]


@dataclass
class DryRunBackend:
    out_dir: str | Path

    def run(self, plan: CommandPlan) -> ExecutionResult:
        out = Path(self.out_dir)
        out.mkdir(parents=True, exist_ok=True)
        (out / "plan.json").write_text(
            json.dumps(plan.to_dict(), ensure_ascii=False, indent=2), encoding="utf-8"
        )
        # 命令脚本会被 Linux/WSL 直接执行，必须固定 LF：Windows 文本模式默认写 CRLF，
        # 会让 bash 把行尾的 \r 当成命令名的一部分（`$'\r': command not found`）。
        (out / "commands.txt").write_text(
            plan.render(), encoding="utf-8", newline="\n"
        )
        result = execute_plan(plan, DryRunRunner())
        payload = {
            "mode": "dry-run",
            "evidence_eligible": False,
            "result": result.to_dict(),
        }
        (out / "run.json").write_text(
            json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        return result
