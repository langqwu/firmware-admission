"""S3R-C1：从未使用的 E3 候选中生成全新盲测集。

本模块只读取旧评测集用于排除、来源清单及其指向的 rootfs。它不读取标签、
预测或缓存，也不调用模型。candidate 表示静态规则曾选出的 E3 候选，control
只表示同文件的近邻片段，不代表人工阴性真值。
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

__all__ = [
    "CHECK_CODES",
    "SEED",
    "build_dataset",
    "load_exclusions",
    "normalize_snippet",
    "validate_rows",
]

SEED = 20261209
CHECK_CODES = (
    "UNAUTH_MGMT_ENDPOINT",
    "CRED_DEFAULT_SERVICE_LOGIN",
    "CRED_DEFAULT_ADMIN_WEB",
    "CRED_HARDCODED_SECRET",
    "EGRESS_FIXED_CLOUD_ENDPOINT",
)
_ROLES = frozenset({"candidate", "control"})
_FORBIDDEN_KEYS = frozenset(
    {
        "label",
        "gold_label",
        "decision",
        "prediction",
        "predictions",
        "model",
        "model_output",
        "verdict",
    }
)
_TEXT_REF_RE = re.compile(r"^(?P<relative>.+):(?P<line>\d+)$")
_BINARY_REF_RE = re.compile(r"^(?P<relative>.+)@0x(?P<offset>[0-9a-fA-F]+)$")


def normalize_snippet(value: str) -> str:
    """将空白折叠为单空格，用于旧集零重叠和集合内唯一性检查。"""
    return " ".join(value.split())


def _read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"{path}:{line_number}: 非法 JSON") from exc
        if not isinstance(row, dict):
            raise ValueError(f"{path}:{line_number}: 根节点必须是对象")
        rows.append(row)
    return rows


def load_exclusions(path: str | Path) -> dict[str, set[str]]:
    """只提取旧集允许用于排除的三类身份。"""
    rows = _read_jsonl(Path(path))
    return {
        "evidence_ids": {str(row["evidence_id"]) for row in rows},
        "raw_refs": {str(row["raw_ref"]) for row in rows},
        "snippets": {
            normalize_snippet(str(row.get("snippet", "")))
            for row in rows
            if normalize_snippet(str(row.get("snippet", "")))
        },
    }


def _root_file(root: Path, relative: str) -> Path:
    target = (root / relative).resolve()
    try:
        target.relative_to(root.resolve())
    except ValueError:
        raise ValueError(f"raw_ref 越出 rootfs: {relative!r}") from None
    if not target.is_file():
        raise FileNotFoundError(f"raw_ref 文件不存在: {relative!r}")
    return target


def _text_pair(root: Path, relative: str, line_number: int) -> tuple[str, str, int]:
    target = _root_file(root, relative)
    lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
    if line_number < 1 or line_number > len(lines):
        raise ValueError(f"raw_ref 行号越界: {relative}:{line_number}")
    candidate = lines[line_number - 1].strip()
    if not candidate:
        raise ValueError(f"candidate 行不是非空文本: {relative}:{line_number}")
    for distance in range(1, max(line_number, len(lines) - line_number + 1)):
        for neighbor in (line_number - 1 + distance, line_number - 1 - distance):
            if 0 <= neighbor < len(lines) and lines[neighbor].strip():
                return candidate, lines[neighbor].strip(), neighbor + 1
    raise ValueError(f"同一文件没有相邻非空 control: {relative}:{line_number}")


def _printable_runs(data: bytes) -> Iterable[tuple[int, int, str]]:
    index = 0
    while index < len(data):
        while index < len(data) and not (32 <= data[index] <= 126):
            index += 1
        start = index
        while index < len(data) and 32 <= data[index] <= 126:
            index += 1
        if index - start >= 4:
            yield start, index, data[start:index].decode("ascii")


def _binary_pair(root: Path, relative: str, offset: int) -> tuple[str, str, int]:
    target = _root_file(root, relative)
    data = target.read_bytes()
    if offset < 0 or offset >= len(data):
        raise ValueError(f"raw_ref 偏移越界: {relative}@0x{offset:x}")
    runs = list(_printable_runs(data))
    candidate_index = next(
        (index for index, (start, end, _) in enumerate(runs) if start <= offset < end),
        None,
    )
    if candidate_index is None:
        raise ValueError(f"偏移不在可打印串内: {relative}@0x{offset:x}")
    start, _, candidate = runs[candidate_index]
    control = ""
    control_offset = -1
    for index in range(candidate_index + 1, len(runs)):
        control_offset, _, text = runs[index]
        if normalize_snippet(text) != normalize_snippet(candidate):
            control = text
            break
    if not control:
        for index in range(candidate_index - 1, -1, -1):
            control_offset, _, text = runs[index]
            if normalize_snippet(text) != normalize_snippet(candidate):
                control = text
                break
    if not control:
        raise ValueError(f"同一二进制没有邻近 control: {relative}@0x{offset:x}")
    return candidate[:180], control[:180], control_offset


def _extract_pair(root: Path, raw_ref: str) -> tuple[str, str, str, str]:
    text_match = _TEXT_REF_RE.fullmatch(raw_ref)
    if text_match:
        relative = text_match.group("relative")
        line_number = int(text_match.group("line"))
        candidate, control, control_line = _text_pair(root, relative, line_number)
        return candidate, raw_ref, control, f"{relative}:{control_line}"
    binary_match = _BINARY_REF_RE.fullmatch(raw_ref)
    if binary_match:
        relative = binary_match.group("relative")
        offset = int(binary_match.group("offset"), 16)
        candidate, control, control_offset = _binary_pair(root, relative, offset)
        return candidate, raw_ref, control, f"{relative}@0x{control_offset:x}"
    raise ValueError(f"raw_ref 缺少行号或二进制偏移: {raw_ref!r}")


def _load_sources(
    source_files: Sequence[str],
) -> tuple[list[dict[str, str]], dict[str, str]]:
    candidates: list[dict[str, str]] = []
    declared_roots: dict[str, str] = {}
    for source_file in source_files:
        data = _read_json(Path(source_file))
        items = data.get("evidence", []) if isinstance(data, dict) else []
        firmware_id = str(data.get("firmware_id", "")).strip()
        rootfs = str(data.get("rootfs", "")).strip()
        if firmware_id and rootfs:
            declared_roots[firmware_id] = rootfs
        for item in items:
            if (
                str(item.get("level", "")) != "E3"
                or str(item.get("check_code", "")) not in CHECK_CODES
            ):
                continue
            candidates.append(
                {
                    "evidence_id": str(item["id"]),
                    "firmware_id": str(item["firmware_id"]),
                    "check_code": str(item["check_code"]),
                    "raw_ref": str(item["raw_ref"]),
                    "detail": str(item.get("detail", "")),
                    "source_file": source_file.replace("\\", "/"),
                }
            )
    candidates.sort(
        key=lambda item: (
            CHECK_CODES.index(item["check_code"]),
            item["firmware_id"],
            item["raw_ref"],
            item["evidence_id"],
        )
    )
    return candidates, declared_roots


def _pick_balanced(
    candidates: Sequence[dict[str, str]],
    limit: int,
) -> list[dict[str, str]]:
    """按 firmware_id 轮转，优先扩大来源覆盖。"""
    groups: dict[str, list[dict[str, str]]] = defaultdict(list)
    for item in candidates:
        groups[item["firmware_id"]].append(item)
    ordered = [groups[key] for key in sorted(groups)]
    picked: list[dict[str, str]] = []
    depth = 0
    while len(picked) < limit:
        added = False
        for group in ordered:
            if depth < len(group):
                picked.append(group[depth])
                added = True
                if len(picked) >= limit:
                    break
        if not added:
            break
        depth += 1
    return picked


def _candidate_pools(
    candidates: Sequence[dict[str, str]],
    exclusions: Mapping[str, set[str]],
) -> tuple[dict[str, list[dict[str, str]]], list[dict[str, str]]]:
    pools: dict[str, list[dict[str, str]]] = {code: [] for code in CHECK_CODES}
    skipped: list[dict[str, str]] = []
    for item in candidates:
        if item["evidence_id"] in exclusions["evidence_ids"]:
            skipped.append({**item, "skip_reason": "old_evidence_id"})
        elif item["raw_ref"] in exclusions["raw_refs"]:
            skipped.append({**item, "skip_reason": "old_raw_ref"})
        else:
            pools[item["check_code"]].append(item)
    return pools, skipped


def _pair_rows(
    item: dict[str, str],
    pair_id: str,
    candidate_ref: str,
    candidate: str,
    control_ref: str,
    control: str,
) -> list[dict[str, str]]:
    common = {
        "firmware_id": item["firmware_id"],
        "check_code": item["check_code"],
        "pair_id": pair_id,
        "source_file": item["source_file"],
        "source_evidence_id": item["evidence_id"],
    }
    return [
        {
            **common,
            "raw_ref": candidate_ref,
            "snippet": candidate,
            "context": (
                f"{item['check_code']}；同文件 candidate，"
                f"来源 evidence {item['evidence_id']}"
            ),
            "role": "candidate",
            "selection_reason": (
                "来源 evidence 的 E3 静态候选，未出现在旧集 "
                "evidence_id/raw_ref/规范化 snippet 中"
            ),
        },
        {
            **common,
            "raw_ref": control_ref,
            "snippet": control,
            "context": (
                f"{item['check_code']}；同文件相邻 non-candidate control，"
                f"与 {item['evidence_id']} 配对"
            ),
            "role": "control",
            "selection_reason": (
                "同一文件相邻非空文本或同一二进制邻近可打印串；"
                "仅为非 candidate 对照，不是人工真值"
            ),
        },
    ]


def _build_pair(
    item: dict[str, str],
    code_index: int,
    pair_number: int,
    roots: Mapping[str, Path],
    exclusions: Mapping[str, set[str]],
    used_snippets: set[str],
) -> tuple[list[dict[str, str]] | None, str]:
    root = roots.get(item["firmware_id"])
    if root is None:
        return None, "missing_local_root"
    try:
        candidate, candidate_ref, control, control_ref = _extract_pair(
            root, item["raw_ref"]
        )
    except (OSError, ValueError) as exc:
        return None, f"extract_failed: {exc}"
    normalized = {
        normalize_snippet(candidate),
        normalize_snippet(control),
    }
    if "" in normalized or len(normalized) != 2:
        return None, "pair_not_distinct"
    if normalized & exclusions["snippets"]:
        return None, "old_snippet_overlap"
    if normalized & used_snippets:
        return None, "internal_snippet_duplicate"
    pair_id = f"C1-{code_index:02d}-{pair_number:02d}"
    return _pair_rows(
        item,
        pair_id,
        candidate_ref,
        candidate,
        control_ref,
        control,
    ), ""


def _select_pairs(
    candidates: Sequence[dict[str, str]],
    exclusions: Mapping[str, set[str]],
    roots: Mapping[str, Path],
    *,
    target_total_pairs: int,
    max_pairs_per_check: int,
) -> tuple[list[dict[str, str]], list[dict[str, str]], Counter[str]]:
    pools, skipped = _candidate_pools(candidates, exclusions)
    selected: list[dict[str, str]] = []
    used_snippets: set[str] = set()
    counts: Counter[str] = Counter()
    attempted: set[tuple[str, str, str]] = set()
    for cap in range(1, max_pairs_per_check + 1):
        for code_index, code in enumerate(CHECK_CODES, 1):
            if counts[code] >= cap:
                continue
            for item in _pick_balanced(pools[code], len(pools[code])):
                key = (code, item["evidence_id"], item["raw_ref"])
                if key in attempted:
                    continue
                attempted.add(key)
                pair, reason = _build_pair(
                    item,
                    code_index,
                    counts[code] + 1,
                    roots,
                    exclusions,
                    used_snippets,
                )
                if pair is None:
                    skipped.append({**item, "skip_reason": reason})
                    continue
                selected.extend(pair)
                counts[code] += 1
                used_snippets.update(
                    normalize_snippet(row["snippet"]) for row in pair
                )
                if counts[code] >= cap:
                    break
        if len(selected) // 2 >= target_total_pairs:
            break
    return selected[: target_total_pairs * 2], skipped, counts


def _shortages(
    counts: Counter[str],
    candidates: Sequence[dict[str, str]],
    exclusions: Mapping[str, set[str]],
    skipped: Sequence[dict[str, str]],
    balanced_target: int,
) -> list[dict[str, Any]]:
    pool_counts = Counter(item["check_code"] for item in candidates)
    shortages = []
    for code in CHECK_CODES:
        if counts[code] >= balanced_target:
            continue
        reasons = Counter(
            str(item["skip_reason"]).split(":", 1)[0]
            for item in skipped
            if item["check_code"] == code and item["skip_reason"] != "old_raw_ref"
        )
        old_coverage = pool_counts[code] == sum(
            item["check_code"] == code
            and (
                item["evidence_id"] in exclusions["evidence_ids"]
                or item["raw_ref"] in exclusions["raw_refs"]
            )
            for item in candidates
        )
        shortages.append(
            {
                "check_code": code,
                "selected_pairs": counts[code],
                "balanced_target_pairs": balanced_target,
                "reason": (
                    "旧集 evidence_id/raw_ref 已覆盖全部来源 candidate"
                    if old_coverage
                    else f"无可用新 pair；候选淘汰原因 {dict(reasons)}"
                ),
            }
        )
    return shortages


def _validate_row_content(
    rows: Sequence[Mapping[str, Any]],
    exclusions: Mapping[str, set[str]],
) -> Counter[str]:
    forbidden = sorted(
        {
            key
            for row in rows
            for key in row
            if key.lower() in _FORBIDDEN_KEYS
        }
    )
    if forbidden:
        raise ValueError(f"数据集含禁止字段: {forbidden}")
    roles = Counter(str(row.get("role", "")) for row in rows)
    if set(roles) != _ROLES or roles["candidate"] != roles["control"]:
        raise ValueError(f"candidate/control 必须成对，实际 {dict(roles)}")
    snippets = [normalize_snippet(str(row.get("snippet", ""))) for row in rows]
    if any(not value for value in snippets):
        raise ValueError("存在空 snippet")
    duplicates = sorted({value for value in snippets if snippets.count(value) > 1})
    if duplicates:
        raise ValueError(f"集合内部 snippet 不唯一: {len(duplicates)}")
    overlap = sorted(set(snippets) & exclusions["snippets"])
    if overlap:
        raise ValueError(f"与旧集规范化 snippet 重叠: {len(overlap)}")
    raw_refs = [str(row.get("raw_ref", "")) for row in rows]
    if any(not value for value in raw_refs):
        raise ValueError("存在空 raw_ref")
    if len(raw_refs) != len(set(raw_refs)):
        raise ValueError("集合内部 raw_ref 必须唯一")
    for row in rows:
        for field in (
            "evidence_id",
            "firmware_id",
            "check_code",
            "raw_ref",
            "snippet",
            "context",
            "role",
            "pair_id",
            "source_file",
            "source_evidence_id",
            "selection_reason",
        ):
            if not str(row.get(field, "")).strip():
                raise ValueError(f"{row.get('evidence_id')}: {field} 为空")
    return roles


def validate_rows(
    rows: Sequence[Mapping[str, Any]],
    exclusions: Mapping[str, set[str]],
    *,
    minimum: int = 24,
    maximum: int = 30,
) -> dict[str, Any]:
    if not minimum <= len(rows) <= maximum:
        raise ValueError(f"样本数必须在 {minimum}..{maximum}，实际 {len(rows)}")
    expected_ids = [f"S3R-{index:04d}" for index in range(1, len(rows) + 1)]
    actual_ids = [str(row.get("evidence_id", "")) for row in rows]
    if actual_ids != expected_ids:
        raise ValueError("evidence_id 必须从 S3R-0001 连续编号且保持文件顺序")
    roles = _validate_row_content(rows, exclusions)
    return {
        "n": len(rows),
        "roles": dict(sorted(roles.items())),
        "by_check": dict(sorted(Counter(str(row["check_code"]) for row in rows).items())),
        "internal_snippet_unique": True,
        "old_snippet_overlap": 0,
        "forbidden_fields": [],
    }


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _path_label(path: Path) -> str:
    try:
        return path.resolve().relative_to(Path.cwd().resolve()).as_posix()
    except ValueError:
        return path.resolve().as_posix()


def _write_manifest(path: Path, files: Sequence[Path]) -> dict[str, str]:
    labels = sorted({_path_label(item) for item in files})
    by_label = {_path_label(item): item for item in files}
    lines = [f"{_sha256(by_label[label])}  {label}" for label in labels]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return {label: _sha256(by_label[label]) for label in labels}


def _verify_manifest(path: Path) -> dict[str, Any]:
    checked = 0
    for line in path.read_text(encoding="utf-8").splitlines():
        expected, label = line.split("  ", 1)
        actual = _sha256(Path(label))
        if actual != expected:
            raise ValueError(f"manifest 哈希不一致: {label}")
        checked += 1
    return {"ok": True, "files": checked}


def _dataset_markdown(
    rows: Sequence[Mapping[str, Any]],
    seed: int,
    target_total_pairs: int,
) -> str:
    counts = Counter(str(row["check_code"]) for row in rows)
    roles = Counter(str(row["role"]) for row in rows)
    lines = [
        "# S3R 全新 E3 盲测集",
        "",
        f"- 样本数：{len(rows)}；目标 {target_total_pairs} 对；"
        f"检查项：5；固定随机种子：{seed}。",
        f"- candidate：{roles['candidate']}；control：{roles['control']}；"
        "两者各 50%。",
        "- `candidate` 表示来源 evidence 中的静态 E3 候选；`control` 表示同一文件"
        "相邻非空文本或同一二进制邻近可打印串。control 不是人工阴性真值。",
        "- 本数据集不含标签、预测或模型输出。`source_file` 与 `raw_ref` 可追溯到"
        "原始 evidence 和 rootfs 文件。",
        "",
        "## 每检查项数量",
        "",
        "| check_code | 条数 | 配对数 |",
        "|---|---:|---:|",
    ]
    for code in CHECK_CODES:
        lines.append(f"| `{code}` | {counts.get(code, 0)} | {counts.get(code, 0) // 2} |")
    lines.extend(
        [
            "",
            "## 排除与唯一性",
            "",
            "- 已按旧集 `evidence_id`、`raw_ref` 和规范化 snippet 排除。",
            "- 新旧规范化 snippet 重叠数：0；集合内部规范化 snippet 重复数：0。",
            "- `selection_audit.json` 记录原 rootfs 声明、实际本地映射和选择理由。",
            "",
        ]
    )
    return "\n".join(lines)


def _write_base_outputs(
    output: Path,
    *,
    rows: Sequence[Mapping[str, Any]],
    seed: int,
    target_total_pairs: int,
    generated_at: str,
    source_files: Sequence[str],
    candidates: Sequence[dict[str, str]],
    selected_counts: Counter[str],
    shortages: Sequence[Mapping[str, Any]],
    skipped: Sequence[dict[str, str]],
) -> dict[str, Path]:
    output.mkdir(parents=True, exist_ok=True)
    paths = {
        "eval_set": output / "eval_set.jsonl",
        "dataset_md": output / "eval_dataset.md",
        "skipped": output / "eval_skipped.json",
        "audit": output / "selection_audit.json",
    }
    paths["eval_set"].write_text(
        "".join(json.dumps(row, ensure_ascii=False) + "\n" for row in rows),
        encoding="utf-8",
    )
    paths["dataset_md"].write_text(
        _dataset_markdown(rows, seed, target_total_pairs),
        encoding="utf-8",
    )
    skipped_payload = {
        "generated_at": generated_at,
        "source_files": list(source_files),
        "source_candidate_count": len(candidates),
        "source_candidate_counts": dict(
            sorted(Counter(item["check_code"] for item in candidates).items())
        ),
        "selected_pairs": dict(sorted(selected_counts.items())),
        "shortages": list(shortages),
        "skipped_count": len(skipped),
        "skipped": list(skipped),
        "note": "control 只表示同文件近邻片段，不是人工阴性真值。",
    }
    paths["skipped"].write_text(
        json.dumps(skipped_payload, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    return paths


def _rootfs_provenance(
    root_map: Mapping[str, Path],
    declared_roots: Mapping[str, str],
    archive_map: Mapping[str, Path],
) -> dict[str, dict[str, str]]:
    result = {}
    for firmware_id in sorted(root_map):
        archive = archive_map.get(firmware_id)
        result[firmware_id] = {
            "declared_rootfs": declared_roots.get(firmware_id, ""),
            "local_rootfs": str(root_map[firmware_id]),
            "archive": _path_label(archive) if archive else "",
            "archive_sha256": _sha256(archive) if archive else "",
        }
    return result


def _audit_pairs(rows: Sequence[Mapping[str, Any]]) -> list[dict[str, str]]:
    pairs = []
    for row in rows:
        if row["role"] != "candidate":
            continue
        pair_rows = [item for item in rows if item["pair_id"] == row["pair_id"]]
        candidate = next(item for item in pair_rows if item["role"] == "candidate")
        control = next(item for item in pair_rows if item["role"] == "control")
        pairs.append(
            {
                "pair_id": str(row["pair_id"]),
                "check_code": str(row["check_code"]),
                "firmware_id": str(row["firmware_id"]),
                "source_evidence_id": str(row["source_evidence_id"]),
                "candidate_raw_ref": str(candidate["raw_ref"]),
                "control_raw_ref": str(control["raw_ref"]),
            }
        )
    return pairs


def _build_audit(
    *,
    generated_at: str,
    seed: int,
    target_total_pairs: int,
    max_pairs_per_check: int,
    eval_set_path: Path,
    source_manifest_path: Path,
    exclusions: Mapping[str, set[str]],
    candidates: Sequence[dict[str, str]],
    selected_counts: Counter[str],
    shortages: Sequence[Mapping[str, Any]],
    declared_roots: Mapping[str, str],
    root_map: Mapping[str, Path],
    archive_map: Mapping[str, Path],
    rows: Sequence[Mapping[str, Any]],
    validation: Mapping[str, Any],
) -> dict[str, Any]:
    return {
        "generated_at": generated_at,
        "seed": seed,
        "target_total_pairs": target_total_pairs,
        "max_pairs_per_check": max_pairs_per_check,
        "inputs": {
            "eval_set": _path_label(eval_set_path),
            "source_manifest": _path_label(source_manifest_path),
            "eval_set_sha256": _sha256(eval_set_path),
            "source_manifest_sha256": _sha256(source_manifest_path),
        },
        "exclusions": {
            name: len(values) for name, values in sorted(exclusions.items())
        },
        "source_candidate_counts": dict(
            sorted(Counter(item["check_code"] for item in candidates).items())
        ),
        "selected_pair_counts": dict(sorted(selected_counts.items())),
        "shortages": list(shortages),
        "rootfs_provenance": _rootfs_provenance(
            root_map,
            declared_roots,
            archive_map,
        ),
        "pairs": _audit_pairs(rows),
        "validation": dict(validation),
    }


def _write_audit_and_manifest(
    output: Path,
    audit: dict[str, Any],
    output_paths: Mapping[str, Path],
    input_paths: Sequence[Path],
) -> dict[str, Any]:
    audit_path = output_paths["audit"]
    audit_path.write_text(
        json.dumps(audit, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    manifest_path = output / "eval_manifest.sha256"
    manifest_files = [*output_paths.values(), *input_paths]
    hashes = _write_manifest(manifest_path, manifest_files)
    audit["manifest"] = {
        "path": _path_label(manifest_path),
        "covered_files": len(hashes),
        "verification": _verify_manifest(manifest_path),
    }
    audit_path.write_text(
        json.dumps(audit, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    _write_manifest(manifest_path, manifest_files)
    return audit


def _prepare_selection(
    *,
    eval_set_path: Path,
    source_manifest_path: Path,
    roots: Mapping[str, str | Path],
    target_total_pairs: int,
    max_pairs_per_check: int,
    seed: int,
) -> dict[str, Any]:
    source_manifest = _read_json(source_manifest_path)
    source_files = [str(item) for item in source_manifest.get("source_files", [])]
    if not source_files:
        raise ValueError("source manifest 缺少 source_files")
    exclusions = load_exclusions(eval_set_path)
    candidates, declared_roots = _load_sources(source_files)
    root_map = {str(key): Path(value) for key, value in roots.items()}
    selected, skipped, selected_counts = _select_pairs(
        candidates,
        exclusions,
        root_map,
        target_total_pairs=target_total_pairs,
        max_pairs_per_check=max_pairs_per_check,
    )
    random.Random(seed).shuffle(selected)
    rows = [
        {"evidence_id": f"S3R-{index:04d}", **row}
        for index, row in enumerate(selected, 1)
    ]
    try:
        validation = validate_rows(rows, exclusions)
    except ValueError as exc:
        skip_counts = Counter(
            str(item["skip_reason"]).split(":", 1)[0] for item in skipped
        )
        raise ValueError(
            f"{exc}; selected_pairs={dict(selected_counts)}; "
            f"skipped={dict(skip_counts)}"
        ) from None
    shortages = _shortages(
        selected_counts,
        candidates,
        exclusions,
        skipped,
        target_total_pairs // len(CHECK_CODES),
    )
    return {
        "source_files": source_files,
        "exclusions": exclusions,
        "candidates": candidates,
        "declared_roots": declared_roots,
        "root_map": root_map,
        "selected_counts": selected_counts,
        "skipped": skipped,
        "shortages": shortages,
        "rows": rows,
        "validation": validation,
    }


def build_dataset(
    *,
    eval_set_path: str | Path,
    source_manifest_path: str | Path,
    output_dir: str | Path,
    roots: Mapping[str, str | Path],
    archives: Mapping[str, str | Path] | None = None,
    target_total_pairs: int = 15,
    max_pairs_per_check: int = 5,
    seed: int = SEED,
) -> dict[str, Any]:
    eval_path, manifest_path = Path(eval_set_path), Path(source_manifest_path)
    prepared = _prepare_selection(
        eval_set_path=eval_path,
        source_manifest_path=manifest_path,
        roots=roots,
        target_total_pairs=target_total_pairs,
        max_pairs_per_check=max_pairs_per_check,
        seed=seed,
    )
    generated_at = datetime.now().astimezone().isoformat(timespec="seconds")
    output = Path(output_dir)
    output_paths = _write_base_outputs(
        output,
        rows=prepared["rows"],
        seed=seed,
        target_total_pairs=target_total_pairs,
        generated_at=generated_at,
        source_files=prepared["source_files"],
        candidates=prepared["candidates"],
        selected_counts=prepared["selected_counts"],
        shortages=prepared["shortages"],
        skipped=prepared["skipped"],
    )
    archive_map = {str(key): Path(value) for key, value in (archives or {}).items()}
    audit = _build_audit(
        generated_at=generated_at,
        seed=seed,
        target_total_pairs=target_total_pairs,
        max_pairs_per_check=max_pairs_per_check,
        eval_set_path=eval_path,
        source_manifest_path=manifest_path,
        exclusions=prepared["exclusions"],
        candidates=prepared["candidates"],
        selected_counts=prepared["selected_counts"],
        shortages=prepared["shortages"],
        declared_roots=prepared["declared_roots"],
        root_map=prepared["root_map"],
        archive_map=archive_map,
        rows=prepared["rows"],
        validation=prepared["validation"],
    )
    source_paths = [Path(item) for item in prepared["source_files"]]
    input_paths = [eval_path, manifest_path, *source_paths, *archive_map.values()]
    return _write_audit_and_manifest(output, audit, output_paths, input_paths)


def _parse_mapping(values: Sequence[str], name: str) -> dict[str, str]:
    result: dict[str, str] = {}
    for value in values:
        if "=" not in value:
            raise ValueError(f"{name} 必须为 KEY=PATH: {value!r}")
        key, path = value.split("=", 1)
        if not key or not path:
            raise ValueError(f"{name} 必须为 KEY=PATH: {value!r}")
        result[key] = path
    return result


def _parse_args(argv: Sequence[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="生成 S3R-C1 全新盲测集")
    parser.add_argument("--eval-set", default="materials/ai/eval_set.jsonl")
    parser.add_argument("--source-manifest", default="materials/ai/eval_skipped.json")
    parser.add_argument("--output-dir", default="materials/ai/s3r")
    parser.add_argument("--root", action="append", default=[], metavar="ID=PATH")
    parser.add_argument("--archive", action="append", default=[], metavar="ID=PATH")
    parser.add_argument("--target-total-pairs", type=int, default=15)
    parser.add_argument("--max-pairs-per-check", type=int, default=5)
    parser.add_argument("--seed", type=int, default=SEED)
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = _parse_args(argv)
    try:
        audit = build_dataset(
            eval_set_path=args.eval_set,
            source_manifest_path=args.source_manifest,
            output_dir=args.output_dir,
            roots=_parse_mapping(args.root, "--root"),
            archives=_parse_mapping(args.archive, "--archive"),
            target_total_pairs=args.target_total_pairs,
            max_pairs_per_check=args.max_pairs_per_check,
            seed=args.seed,
        )
    except (KeyError, OSError, ValueError) as exc:
        print(f"S3R-C1 生成失败: {exc}", file=sys.stderr)
        return 2
    validation = audit["validation"]
    print(
        f"n={validation['n']} "
        f"candidate={validation['roles']['candidate']} "
        f"control={validation['roles']['control']} "
        f"old_overlap={validation['old_snippet_overlap']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
