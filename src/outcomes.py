"""负向检查结果契约。

`clear` 不是“没有找到证据”，而是“完成了一个明确的负向探针，并保留可重放的
命令与原始产物”。本模块只负责严格校验和读写，不执行探针。
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Mapping

__all__ = [
    "OUTCOMES_SCHEMA",
    "OutcomesDocument",
    "ProbeOutcome",
    "load_outcomes",
    "write_outcomes",
]

OUTCOMES_SCHEMA = "firmware-admission.outcomes/1"
_STATUSES = frozenset({"clear", "found", "not_tested"})
_AUDITED_STATUSES = frozenset({"clear", "found"})
_ROOT = Path(__file__).resolve().parents[1]


def _required_text(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name} 必须是非空字符串")
    return value.strip()


def _ref_path(raw_ref: str) -> Path:
    """去掉行号、二进制偏移或 flow 片段，只保留文件路径。"""
    path_text = raw_ref.split("#", 1)[0]
    path_text = re.sub(r":\d+$", "", path_text)
    path_text = path_text.split("@0x", 1)[0]
    return Path(path_text)


@dataclass(frozen=True)
class ProbeOutcome:
    """单个检查项的可审计结果。"""

    check_code: str
    status: str
    probe: str = ""
    command: str = ""
    raw_ref: str = ""
    observed: str = ""
    reason: str = ""

    def __post_init__(self) -> None:
        _required_text(self.check_code, "check_code")
        if self.status not in _STATUSES:
            raise ValueError(
                f"{self.check_code}.status 只接受 {sorted(_STATUSES)}，收到 {self.status!r}"
            )
        if self.status in _AUDITED_STATUSES:
            for value, name in (
                (self.probe, "probe"),
                (self.command, "command"),
                (self.raw_ref, "raw_ref"),
                (self.observed, "observed"),
            ):
                _required_text(value, f"{self.check_code}.{name}")
        elif not self.reason.strip():
            raise ValueError(f"{self.check_code}=not_tested 必须说明 reason")

    def to_dict(self) -> dict[str, str]:
        return {
            "status": self.status,
            "probe": self.probe,
            "command": self.command,
            "raw_ref": self.raw_ref,
            "observed": self.observed,
            "reason": self.reason,
        }


@dataclass(frozen=True)
class OutcomesDocument:
    """一次运行完整的 9 项结果；firmware_id/run_id 用于防止串样例。"""

    firmware_id: str
    run_id: str
    generated_at: str
    checks: dict[str, ProbeOutcome] = field(default_factory=dict)
    schema: str = OUTCOMES_SCHEMA

    def __post_init__(self) -> None:
        _required_text(self.firmware_id, "firmware_id")
        _required_text(self.run_id, "run_id")
        _required_text(self.generated_at, "generated_at")
        if self.schema != OUTCOMES_SCHEMA:
            raise ValueError(f"schema 必须为 {OUTCOMES_SCHEMA!r}")
        for code, outcome in self.checks.items():
            if code != outcome.check_code:
                raise ValueError(
                    f"checks[{code!r}].check_code 不一致: {outcome.check_code!r}"
                )

    def status_map(self) -> dict[str, ProbeOutcome]:
        return dict(self.checks)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "firmware_id": self.firmware_id,
            "run_id": self.run_id,
            "generated_at": self.generated_at,
            "checks": {
                code: self.checks[code].to_dict()
                for code in sorted(self.checks)
            },
        }


def _validate_ref(raw_ref: str, code: str, base_dir: Path) -> None:
    path = _ref_path(raw_ref)
    if path.is_absolute():
        raise ValueError(f"{code}.raw_ref 必须是项目内相对路径: {raw_ref!r}")
    target = (base_dir / path).resolve()
    try:
        target.relative_to(base_dir.resolve())
    except ValueError:
        raise ValueError(f"{code}.raw_ref 越出项目目录: {raw_ref!r}") from None
    if not target.is_file():
        raise ValueError(f"{code}.raw_ref 文件不存在: {raw_ref!r}")
    if target.stat().st_size == 0:
        raise ValueError(f"{code}.raw_ref 文件为空: {raw_ref!r}")


def load_outcomes(
    path: str | Path,
    *,
    expected_codes: Iterable[str] | None = None,
    require_complete: bool = False,
    base_dir: str | Path = _ROOT,
) -> OutcomesDocument:
    """读取结构化 outcomes，并验证 clear/found 的原始产物确实存在。"""
    source = Path(path)
    data = json.loads(source.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("outcomes JSON 根节点必须是对象")
    if data.get("schema") != OUTCOMES_SCHEMA:
        raise ValueError(
            f"outcomes 必须使用 {OUTCOMES_SCHEMA}；"
            "旧版 check_code -> clear 的扁平格式不再允许"
        )
    raw_checks = data.get("checks")
    if not isinstance(raw_checks, dict) or not raw_checks:
        raise ValueError("outcomes.checks 必须是非空对象")

    root = Path(base_dir)
    checks: dict[str, ProbeOutcome] = {}
    for code, raw in raw_checks.items():
        if not isinstance(raw, dict):
            raise ValueError(f"checks[{code!r}] 必须是对象")
        outcome = ProbeOutcome(
            check_code=str(code),
            status=str(raw.get("status", "")),
            probe=str(raw.get("probe", "")),
            command=str(raw.get("command", "")),
            raw_ref=str(raw.get("raw_ref", "")),
            observed=str(raw.get("observed", "")),
            reason=str(raw.get("reason", "")),
        )
        if outcome.status in _AUDITED_STATUSES:
            _validate_ref(outcome.raw_ref, code, root)
        checks[code] = outcome

    expected = set(expected_codes or ())
    if expected:
        unknown = set(checks) - expected
        if unknown:
            raise ValueError(f"outcomes 含未知 check_code: {sorted(unknown)}")
        if require_complete:
            missing = expected - set(checks)
            if missing:
                raise ValueError(f"outcomes 缺少检查项: {sorted(missing)}")

    return OutcomesDocument(
        schema=str(data.get("schema")),
        firmware_id=str(data.get("firmware_id", "")),
        run_id=str(data.get("run_id", "")),
        generated_at=str(data.get("generated_at", "")),
        checks=checks,
    )


def write_outcomes(path: str | Path, document: OutcomesDocument) -> Path:
    """确定性写出 outcomes；调用方显式提供 generated_at。"""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(document.to_dict(), ensure_ascii=False, indent=2) + "\n"
    with target.open("w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)
    return target
