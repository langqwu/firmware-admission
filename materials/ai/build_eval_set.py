#!/usr/bin/env python3
"""构建 80–100 条 E3 盲测集；只提取原文，不调用模型或预填标签。"""

from __future__ import annotations

import csv
import hashlib
import json
import random
import re
from collections import Counter, defaultdict
from datetime import date
from pathlib import Path
from typing import Iterable

PROJECT_ROOT = Path(__file__).resolve().parents[2]
OUTPUT_DIR = PROJECT_ROOT / "materials" / "ai"
SEED = 20261208
MAX_SNIPPET_CHARS = 1_600

EVIDENCE_PATHS = (
    "materials/evidence_sample_a1.json",
    "materials/evidence_sample_a2.json",
    "materials/evidence_sample.json",
    "materials/evidence_sample_a3_19.json",
    "materials/evidence_sample_clean_openwrt.json",
    "materials/firmae/evidence_sample_R1.json",
    "materials/firmae/evidence_sample_R2.json",
    "materials/firmae/evidence_sample_R3.json",
    "materials/firmae/evidence_sample_C1.json",
    "materials/firmae/evidence_sample_C2.json",
    "materials/firmae/evidence_sample_C3.json",
    "materials/firmae/evidence_sample_C4.json",
    "materials/firmae/evidence_sample_C5.json",
    "materials/firmae/evidence_sample_OPENWRT.json",
)

CHECK_CONTEXT = {
    "CRED_DEFAULT_ADMIN_WEB": "Web 管理界面默认口令可登录",
    "CRED_DEFAULT_SERVICE_LOGIN": "Telnet/SSH 服务默认凭据可登录",
    "CRED_HARDCODED_SECRET": "固件内硬编码口令/密钥文件",
    "UNAUTH_MGMT_ENDPOINT": "未认证访问管理接口（goform/cgi 等）",
    "EGRESS_FIXED_CLOUD_ENDPOINT": "硬编码云平台/厂商服务端外联地址",
}

CATEGORY_CHECKS = {
    "CRED": (
        ("CRED_DEFAULT_ADMIN_WEB", 5),
        ("CRED_DEFAULT_SERVICE_LOGIN", 5),
        ("CRED_HARDCODED_SECRET", 5),
    ),
    "UNAUTH": (("UNAUTH_MGMT_ENDPOINT", 15),),
    "EGRESS": (("EGRESS_FIXED_CLOUD_ENDPOINT", 15),),
}

LINE_REF = re.compile(r"(.+):(\d+)\Z")
BINARY_REF = re.compile(r"(.+)@0x([0-9a-fA-F]+)\Z")
PRINTABLE_RUN = re.compile(rb"[\x09\x0a\x0d\x20-\x7e]{16,160}")


def _inside(root: Path, relative: str) -> Path:
    target = (root / relative).resolve()
    try:
        target.relative_to(root.resolve())
    except ValueError as exc:
        raise ValueError(f"raw_ref 越出 rootfs: {relative!r}") from exc
    return target


def _readable(text: str) -> bool:
    if not text.strip():
        return False
    printable = sum(char.isprintable() or char in "\n\t" for char in text)
    return printable / len(text) >= 0.60


def _read_ref(root: Path, raw_ref: str) -> tuple[str, Path, int | None, int | None]:
    line_match = LINE_REF.fullmatch(raw_ref)
    if line_match:
        relative, line_number = line_match.group(1), int(line_match.group(2))
        return relative, _inside(root, relative), line_number, None
    binary_match = BINARY_REF.fullmatch(raw_ref)
    if binary_match:
        relative, offset_text = binary_match.group(1), binary_match.group(2)
        return relative, _inside(root, relative), None, int(offset_text, 16)
    raise ValueError(f"raw_ref 缺少行号或二进制偏移: {raw_ref!r}")


def _line_snippet(root: Path, raw_ref: str) -> str:
    _, target, line_number, _ = _read_ref(root, raw_ref)
    if not target.is_file():
        raise FileNotFoundError(f"raw_ref 文件不存在: {raw_ref!r}")
    with target.open("r", encoding="utf-8", errors="replace") as handle:
        for current, line in enumerate(handle, 1):
            if current == line_number:
                snippet = line.strip()[:MAX_SNIPPET_CHARS]
                if not _readable(snippet):
                    raise ValueError("文本片段为空或不可读")
                return snippet
    raise ValueError(f"raw_ref 行号越界: {raw_ref!r}")


def _binary_snippet(root: Path, raw_ref: str) -> str:
    _, target, _, offset = _read_ref(root, raw_ref)
    if not target.is_file():
        raise FileNotFoundError(f"raw_ref 文件不存在: {raw_ref!r}")
    data = target.read_bytes()
    if offset is None or offset >= len(data):
        raise ValueError(f"raw_ref 偏移越界: {raw_ref!r}")
    window = data[offset : offset + MAX_SNIPPET_CHARS]
    terminator = window.find(b"\x00")
    if terminator >= 0:
        window = window[:terminator]
    snippet = window.decode("utf-8", "replace").strip()
    if not _readable(snippet):
        raise ValueError("二进制片段为空或不可读")
    return snippet


def read_snippet(root: Path, raw_ref: str) -> str:
    if LINE_REF.fullmatch(raw_ref):
        return _line_snippet(root, raw_ref)
    return _binary_snippet(root, raw_ref)


def _fingerprint(snippet: str) -> str:
    normalized = re.sub(r"\s+", " ", snippet).strip()
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def load_candidates() -> tuple[list[dict[str, str]], list[dict[str, str]]]:
    candidates: list[dict[str, str]] = []
    skipped: list[dict[str, str]] = []
    for relative_path in EVIDENCE_PATHS:
        path = PROJECT_ROOT / relative_path
        data = json.loads(path.read_text(encoding="utf-8"))
        root = Path(data["rootfs"])
        for item in data.get("evidence", []):
            if item.get("level") != "E3":
                continue
            candidate = {
                "source_evidence_id": str(item["id"]),
                "firmware_id": str(item["firmware_id"]),
                "check_code": str(item["check_code"]),
                "raw_ref": str(item["raw_ref"]),
                "rootfs": str(root),
                "source_file": relative_path,
            }
            try:
                candidate["snippet"] = read_snippet(root, candidate["raw_ref"])
                candidates.append(candidate)
            except (OSError, ValueError) as exc:
                skipped.append(
                    {
                        "stage": "candidate_extract",
                        **candidate,
                        "reason": str(exc),
                    }
                )
    return candidates, skipped


def _round_robin(candidates: Iterable[dict[str, str]], limit: int) -> list[dict[str, str]]:
    by_firmware: dict[str, list[dict[str, str]]] = defaultdict(list)
    for candidate in candidates:
        by_firmware[candidate["firmware_id"]].append(candidate)
    rng = random.Random(SEED)
    firmware_order = sorted(by_firmware)
    rng.shuffle(firmware_order)
    for firmware_id in firmware_order:
        by_firmware[firmware_id].sort(key=lambda item: item["raw_ref"])

    selected: list[dict[str, str]] = []
    seen: set[str] = set()
    while len(selected) < limit:
        progressed = False
        for firmware_id in firmware_order:
            while by_firmware[firmware_id]:
                candidate = by_firmware[firmware_id].pop(0)
                candidate_key = f"{candidate['firmware_id']}:{candidate['raw_ref']}"
                if candidate_key in seen:
                    continue
                seen.add(candidate_key)
                selected.append(candidate)
                progressed = True
                break
            if len(selected) == limit:
                break
        if not progressed:
            break
    return selected


def select_candidates(candidates: list[dict[str, str]]) -> list[dict[str, str]]:
    selected: list[dict[str, str]] = []
    for checks in CATEGORY_CHECKS.values():
        for check_code, limit in checks:
            pool = [item for item in candidates if item["check_code"] == check_code]
            selected.extend(_round_robin(pool, limit))
    return selected


def _candidate_refs(candidates: Iterable[dict[str, str]]) -> dict[Path, set[str]]:
    refs: dict[Path, set[str]] = defaultdict(set)
    for item in candidates:
        refs[Path(item["rootfs"])].add(item["raw_ref"])
    return refs


def _line_control(
    root: Path,
    raw_ref: str,
    excluded_refs: set[str],
    excluded_fingerprints: set[str],
) -> dict[str, str]:
    relative, target, line_number, _ = _read_ref(root, raw_ref)
    if line_number is None or not target.is_file():
        raise ValueError("无法从该 raw_ref 生成文本对照")
    lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
    for distance in range(1, min(len(lines), 60)):
        for candidate_line in (line_number - distance, line_number + distance):
            if not 1 <= candidate_line <= len(lines):
                continue
            snippet = lines[candidate_line - 1].strip()[:MAX_SNIPPET_CHARS]
            control_ref = f"{relative}:{candidate_line}"
            if control_ref in excluded_refs or not _readable(snippet):
                continue
            if _fingerprint(snippet) in excluded_fingerprints:
                continue
            return {"raw_ref": control_ref, "snippet": snippet}
    raise ValueError("同一文本文件中找不到可用的非候选对照行")


def _binary_control(
    root: Path,
    raw_ref: str,
    excluded_refs: set[str],
    excluded_fingerprints: set[str],
) -> dict[str, str]:
    relative, target, _, offset = _read_ref(root, raw_ref)
    if offset is None or not target.is_file():
        raise ValueError("无法从该 raw_ref 生成二进制对照")
    data = target.read_bytes()
    starts_and_ends: list[tuple[int, int]] = []
    center = offset
    for radius in (256, 1_024, 4_096, 16_384):
        start_search = max(0, center - radius)
        end_search = min(len(data), center + radius)
        starts_and_ends.extend(
            (start_search + match.start(), start_search + match.end())
            for match in PRINTABLE_RUN.finditer(data[start_search:end_search])
        )
    starts_and_ends.sort(key=lambda pair: (abs(pair[0] - offset), pair[0]))
    for run_start, run_end in starts_and_ends:
        snippet_bytes = data[run_start:run_end].strip()
        snippet = snippet_bytes.decode("utf-8", "replace")
        control_ref = f"{relative}@0x{run_start:x}"
        if control_ref in excluded_refs or not _readable(snippet):
            continue
        if _fingerprint(snippet) in excluded_fingerprints:
            continue
        return {"raw_ref": control_ref, "snippet": snippet}
    raise ValueError("同一二进制文件中找不到可用的非候选 ASCII 串")


def _fallback_text_control(
    root: Path,
    raw_ref: str,
    excluded_refs: set[str],
    excluded_fingerprints: set[str],
) -> dict[str, str]:
    _, target, _, _ = _read_ref(root, raw_ref)
    search_dirs = [target.parent, root / "etc", root]
    visited: set[Path] = set()
    for directory in search_dirs:
        if directory in visited or not directory.is_dir():
            continue
        visited.add(directory)
        for path in sorted(directory.iterdir()):
            if not path.is_file() or path.stat().st_size > 512_000:
                continue
            data = path.read_bytes()
            if b"\x00" in data[:4_096]:
                continue
            relative = path.relative_to(root).as_posix()
            for line_number, raw_line in enumerate(data.splitlines(), 1):
                snippet = raw_line.decode("utf-8", "replace").strip()[:MAX_SNIPPET_CHARS]
                control_ref = f"{relative}:{line_number}"
                if control_ref in excluded_refs or not _readable(snippet):
                    continue
                if _fingerprint(snippet) in excluded_fingerprints:
                    continue
                return {"raw_ref": control_ref, "snippet": snippet}
    raise ValueError("同一 rootfs 中找不到可用的文本非候选对照")


def make_control(
    candidate: dict[str, str],
    all_candidates: list[dict[str, str]],
    excluded_fingerprints: set[str],
) -> dict[str, str]:
    root = Path(candidate["rootfs"])
    refs = _candidate_refs(all_candidates)[root]
    try:
        if LINE_REF.fullmatch(candidate["raw_ref"]):
            return _line_control(root, candidate["raw_ref"], refs, excluded_fingerprints)
        return _binary_control(root, candidate["raw_ref"], refs, excluded_fingerprints)
    except ValueError:
        return _fallback_text_control(root, candidate["raw_ref"], refs, excluded_fingerprints)


def build_pairs(
    candidates: list[dict[str, str]],
) -> tuple[list[dict[str, str]], list[dict[str, str]]]:
    selected = select_candidates(candidates)
    pairs: list[dict[str, str]] = []
    skipped: list[dict[str, str]] = []
    used_fingerprints = {_fingerprint(item["snippet"]) for item in selected}
    for candidate in selected:
        try:
            control = make_control(candidate, candidates, used_fingerprints)
            used_fingerprints.add(_fingerprint(control["snippet"]))
            pairs.append(
                {
                    "candidate": candidate,
                    "control": {
                        **control,
                        "firmware_id": candidate["firmware_id"],
                        "check_code": candidate["check_code"],
                    },
                }
            )
        except (OSError, ValueError) as exc:
            skipped.append(
                {
                    "stage": "control_extract",
                    "source_evidence_id": candidate["source_evidence_id"],
                    "firmware_id": candidate["firmware_id"],
                    "check_code": candidate["check_code"],
                    "raw_ref": candidate["raw_ref"],
                    "reason": str(exc),
                }
            )
    return pairs, skipped


def flatten(pairs: list[dict[str, dict[str, str]]]) -> list[dict[str, str]]:
    rows: list[dict[str, str]] = []
    for pair in pairs:
        for role in ("candidate", "control"):
            item = pair[role]
            rows.append(
                {
                    "firmware_id": item["firmware_id"],
                    "check_code": item["check_code"],
                    "raw_ref": item["raw_ref"],
                    "snippet": item["snippet"],
                    "context": CHECK_CONTEXT[item["check_code"]],
                }
            )
    random.Random(SEED).shuffle(rows)
    for index, row in enumerate(rows, 1):
        row["evidence_id"] = f"EVAL-{index:04d}"
    return [
        {
            "evidence_id": row["evidence_id"],
            "firmware_id": row["firmware_id"],
            "check_code": row["check_code"],
            "raw_ref": row["raw_ref"],
            "snippet": row["snippet"],
            "context": row["context"],
        }
        for row in rows
    ]


def write_outputs(
    rows: list[dict[str, str]],
    pairs: list[dict[str, dict[str, str]]],
    skipped: list[dict[str, str]],
    source_candidate_count: int,
) -> None:
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    set_path = OUTPUT_DIR / "eval_set.jsonl"
    with set_path.open("w", encoding="utf-8", newline="\n") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")

    labels_path = OUTPUT_DIR / "eval_labels.csv"
    with labels_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle, lineterminator="\n")
        writer.writerow(["evidence_id", "label", "notes", "annotator", "labeled_at"])
        for row in rows:
            writer.writerow([row["evidence_id"], "", "", "", ""])

    category_counts = Counter(row["check_code"] for row in rows)
    snippet_counts = Counter(_fingerprint(row["snippet"]) for row in rows)
    duplicate_rows = sum(count - 1 for count in snippet_counts.values() if count > 1)
    locatable_candidates = source_candidate_count - sum(
        item["stage"] == "candidate_extract" for item in skipped
    )
    skipped_path = OUTPUT_DIR / "eval_skipped.json"
    skipped_path.write_text(
        json.dumps(
            {
                "generated_at": date.today().isoformat(),
                "source_files": list(EVIDENCE_PATHS),
                "source_candidate_count": source_candidate_count,
                "sampled_pairs": len(pairs),
                "sampled_rows": len(rows),
                "candidate_rows": len(pairs),
                "non_candidate_control_rows": len(pairs),
                "skipped_count": len(skipped),
                "skipped": skipped,
                "note": "非候选对照只表示未被现有静态规则选为候选，不是人工阴性标签。",
            },
            ensure_ascii=False,
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )

    dataset_path = OUTPUT_DIR / "eval_dataset.md"
    dataset_path.write_text(
        f"""# E3 AI 盲测集说明

- 生成日期：{date.today().isoformat()}
- 样本量：{len(rows)} 条（候选 E3 原文 {len(pairs)} 条，同文件/同二进制非候选对照 {len(pairs)} 条）
- 标签状态：全部为空；未调用 MaaS，未使用模型预测或历史标签预填
- 随机种子：`{SEED}`；样本已打乱并分配 `EVAL-0001` 起的编号

## 来源

只读取以下现有 evidence 与其中记录的 rootfs：

{chr(10).join(f"- `{path}`" for path in EVIDENCE_PATHS)}

候选片段按 `raw_ref` 从 rootfs 原文件重新读取。非候选对照取自同一文件的相邻非空文本行，
或同一二进制的邻近可打印 ASCII 串；原文件没有可用对照时，从同一 rootfs 的邻近文本文件取。
这不是人工阴性判断。

## 样本构成

| 类别 | 样本数 |
|---|---:|
| CRED | {sum(value for code, value in category_counts.items() if code.startswith("CRED"))} |
| UNAUTH | {sum(value for code, value in category_counts.items() if code.startswith("UNAUTH"))} |
| EGRESS | {sum(value for code, value in category_counts.items() if code.startswith("EGRESS"))} |

| 检查项 | 样本数 |
|---|---:|
{chr(10).join(f"| `{code}` | {category_counts[code]} |" for code in CHECK_CONTEXT)}

90 条中有 {len(snippet_counts)} 个不同的规范化片段文本，{duplicate_rows} 行与其他行重复，
单个文本最多出现 {max(snippet_counts.values())} 次。这些重复主要来自同厂商不同固件复用同一字符串，
保留用于检查跨固件一致性；S3 统计时不能把重复行当作完全独立的泛化证据。

## 为什么不是已标注的正负集

任务要求“不提前替人工做标签”，因此输出中没有 `prediction`、`decision`、`label`
或真值字段。候选/非候选只用于满足来源覆盖与数量平衡，二者都可能被人工标为
`support`、`reject` 或 `uncertain`。二义性片段被保留，没有按规则先验删除。

## 标注

在 `eval_labels.csv` 中填写：

- `support`：片段确实支持对应的 `check_code`；
- `reject`：片段不能支持该风险；
- `uncertain`：仅凭片段无法判断。

不要修改 `eval_set.jsonl` 的 `evidence_id`、`raw_ref` 或 `snippet`。标签列初始为空。

## 排除记录

无法定位的 `raw_ref`、空行或不可读二进制片段记录在 `eval_skipped.json`。
本次源 E3 候选共 {source_candidate_count} 条，可定位原文 {locatable_candidates} 条；
构建后保留 {len(pairs)} 对候选/对照，
跳过 {len(skipped)} 项；跳过项不补猜测样本。
""",
        encoding="utf-8",
    )


def main() -> int:
    candidates, extraction_skipped = load_candidates()
    pairs, control_skipped = build_pairs(candidates)
    required_pairs = sum(limit for checks in CATEGORY_CHECKS.values() for _, limit in checks)
    if len(pairs) != required_pairs:
        raise RuntimeError(f"只生成 {len(pairs)} 对，目标 {required_pairs} 对；请检查 skipped")
    rows = flatten(pairs)
    if not 80 <= len(rows) <= 100:
        raise RuntimeError(f"样本量 {len(rows)} 不在 80..100")
    write_outputs(
        rows,
        pairs,
        extraction_skipped + control_skipped,
        len(candidates) + len(extraction_skipped),
    )
    print(f"rows={len(rows)} pairs={len(pairs)} skipped={len(extraction_skipped) + len(control_skipped)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
