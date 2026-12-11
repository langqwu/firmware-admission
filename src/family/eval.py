"""§5 评测：留一验证、分档精确率/召回率、跨族误报率与三条基线。

锚点证据来源：留一验证用该固件自身的静态特征作为证据集合（60 台里只有 A2 有
运行期 evidence.json，其余不能凭空造运行期证据）；A2 的单点案例见 query 输出。
"""

from __future__ import annotations

import csv
import json
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Iterable, Sequence

from src.family import rules
from src.family.index import cert_identity, cred_hash
from src.family.query import impact_from_objects

__all__ = [
    "baseline_model_prefix",
    "build_report",
    "build_integrity_report",
    "detect_corpus_clusters",
    "evaluate",
    "load_labels",
    "load_label_rows",
    "load_features",
    "objects_full",
    "render_integrity_report",
    "validate_label_rows",
]

NEGATIVE_FAMILIES = frozenset({"OpenWrt", "NEG"})
LABEL_REQUIRED_FIELDS = (
    "id",
    "family_id",
    "label_source",
    "source_version",
    "labeled_at",
    "reviewer",
    "approval_status",
)


def load_labels(path: str | Path) -> dict[str, str]:
    out: dict[str, str] = {}
    with Path(path).open(encoding="utf-8", newline="") as f:
        for row in csv.DictReader(f):
            fid = (row.get("id") or "").strip()
            fam = (row.get("family_id") or "").strip()
            if not fid or not fam:
                raise ValueError(f"labels.csv 缺列: {row}")
            out[fid] = fam
    return out


def load_label_rows(path: str | Path) -> list[dict[str, str]]:
    with Path(path).open(encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f)
        if reader.fieldnames is None:
            raise ValueError("labels.csv 缺少表头")
        return [dict(row) for row in reader]


def _parse_label_time(value: str) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed


def validate_label_rows(
    rows: Sequence[dict[str, str]],
    *,
    now: datetime | None = None,
) -> dict[str, Any]:
    """检查标签来源、版本、时间和审批链；不把占位值当成真人复核。"""

    current = now or datetime.now().astimezone()
    seen: set[str] = set()
    invalid: list[dict[str, Any]] = []
    approvals = 0
    fresh = 0
    for index, row in enumerate(rows, start=2):
        missing = [
            field
            for field in LABEL_REQUIRED_FIELDS
            if not (row.get(field) or "").strip()
        ]
        errors: list[str] = []
        if missing:
            errors.append("缺少字段: " + ",".join(missing))
        fid = (row.get("id") or "").strip()
        if not fid:
            errors.append("id 为空")
        elif fid in seen:
            errors.append(f"id 重复: {fid}")
        else:
            seen.add(fid)
        raw_time = (row.get("labeled_at") or "").strip()
        if raw_time:
            labeled_at = _parse_label_time(raw_time)
            if labeled_at is None:
                errors.append("labeled_at 不是带时区的 ISO-8601")
            elif labeled_at > current:
                errors.append("labeled_at 晚于审计时间")
            else:
                fresh += 1
        approval = (row.get("approval_status") or "").strip()
        if approval:
            if approval not in {"pending", "approved", "rejected"}:
                errors.append("approval_status 只接受 pending/approved/rejected")
            elif approval == "approved":
                approvals += 1
                digest = (row.get("approval_sha256") or "").strip()
                if len(digest) != 64 or any(
                    char not in "0123456789abcdef" for char in digest.lower()
                ):
                    errors.append("approved 标签缺少 approval_sha256")
        if errors:
            invalid.append({"row": index, "id": fid, "errors": errors})
    return {
        "total": len(rows),
        "valid": len(rows) - len(invalid),
        "invalid": len(invalid),
        "approval_complete": approvals,
        "approval_pending": sum(
            (row.get("approval_status") or "").strip() == "pending"
            for row in rows
        ),
        "timestamp_valid": fresh,
        "release_ready": bool(rows)
        and not invalid
        and approvals == len(rows),
        "invalid_rows": invalid,
    }


def detect_corpus_clusters(
    features: Sequence[dict[str, Any]],
    *,
    min_shared_files: int = 2,
) -> dict[str, Any]:
    """检测重复固件与高频共享文件簇；输出只作复核线索，不改 verdict。"""

    if min_shared_files < 2:
        raise ValueError("min_shared_files 必须 >= 2")
    by_hash: dict[str, list[str]] = {}
    file_sets: dict[str, set[str]] = {}
    file_owners: dict[str, set[str]] = {}
    for feature in features:
        fid = str(feature["firmware_id"])
        digest = str(feature.get("sha256") or "")
        if digest:
            by_hash.setdefault(digest, []).append(fid)
        hashes = {
            str(item.get("sha256"))
            for item in feature.get("files", [])
            if item.get("sha256")
        }
        file_sets[fid] = hashes
        for value in hashes:
            file_owners.setdefault(value, set()).add(fid)

    shared_pairs: dict[tuple[str, str], set[str]] = {}
    ids = sorted(file_sets)
    for index, left in enumerate(ids):
        for right in ids[index + 1 :]:
            shared = file_sets[left] & file_sets[right]
            if len(shared) >= min_shared_files:
                shared_pairs[(left, right)] = shared

    exact_duplicates = [
        ids
        for ids in by_hash.values()
        if len(ids) >= 2
    ]
    suspicious_families: list[dict[str, Any]] = []
    for left, right in shared_pairs:
        fw_left = next(item for item in features if item["firmware_id"] == left)
        fw_right = next(item for item in features if item["firmware_id"] == right)
        if fw_left.get("family") != fw_right.get("family"):
            suspicious_families.append(
                {
                    "left": left,
                    "right": right,
                    "left_family": fw_left.get("family"),
                    "right_family": fw_right.get("family"),
                    "shared_files": len(shared_pairs[(left, right)]),
                }
            )
    return {
        "firmware_count": len(features),
        "exact_duplicate_clusters": exact_duplicates,
        "shared_file_pair_count": len(shared_pairs),
        "shared_file_pairs": [
            {
                "left": left,
                "right": right,
                "shared_files": len(shared),
            }
            for (left, right), shared in sorted(
                shared_pairs.items(),
                key=lambda item: (-len(item[1]), item[0]),
            )[:50]
        ],
        "cross_family_shared_clusters": suspicious_families[:50],
        "cross_family_cluster_count": len(suspicious_families),
        "warnings": (
            ["存在完全相同的固件哈希，需核对是否重复上传"]
            if exact_duplicates
            else []
        )
        + (
            ["存在跨族高频共享文件，需核对公共 SDK 或复制夹具"]
            if suspicious_families
            else []
        ),
        "action": "review_candidates_only",
    }


def build_integrity_report(
    feature_dir: str | Path,
    labels_path: str | Path,
    *,
    now: datetime | None = None,
) -> dict[str, Any]:
    features = load_features(feature_dir)
    rows = load_label_rows(labels_path)
    feature_ids = {str(item["firmware_id"]) for item in features}
    label_ids = {
        value
        for row in rows
        if (value := (row.get("id") or "").strip())
    }
    labels = validate_label_rows(rows, now=now)
    labels["features_without_labels"] = sorted(feature_ids - label_ids)
    labels["labels_without_features"] = sorted(label_ids - feature_ids)
    labels["release_ready"] = (
        labels["release_ready"]
        and not labels["features_without_labels"]
    )
    return {
        "schema": "firmware-admission.family-integrity/1",
        "generated_at": (now or datetime.now().astimezone()).isoformat(),
        "corpus": detect_corpus_clusters(features),
        "labels": labels,
        "label_schema": list(LABEL_REQUIRED_FIELDS),
        "limitations": [
            "重复簇与跨族共享只生成复核线索，不改变同族归属或固件 verdict。",
            "缺少来源、版本、时间和审批链的现有标签不得作为发布级人工真值。",
            "合成夹具审批不能冒充真实人工审批。",
        ],
    }


def render_integrity_report(report: dict[str, Any]) -> str:
    corpus = report["corpus"]
    labels = report["labels"]
    lines = [
        "# P1-06 同族语料与标签完整性审计",
        "",
        f"- 语料固件：{corpus['firmware_count']}",
        f"- 完全重复固件簇：{len(corpus['exact_duplicate_clusters'])}",
        f"- 至少两个共享文件的固件对：{corpus['shared_file_pair_count']}",
        f"- 跨族共享复核线索：{corpus['cross_family_cluster_count']}",
        f"- 标签记录：{labels['total']}",
        f"- 标签字段有效：{labels['valid']}",
        f"- 带批准哈希：{labels['approval_complete']}",
        f"- 特征无标签：{len(labels['features_without_labels'])}",
        f"- 标签无特征：{len(labels['labels_without_features'])}",
        f"- 发布级标签就绪：{'是' if labels['release_ready'] else '否'}",
        "",
        "## 标签审批缺口",
        "",
    ]
    if labels["invalid_rows"]:
        lines.extend(
            [
                "| 行 | ID | 问题 |",
                "|---:|---|---|",
                *[
                    f"| {item['row']} | `{item['id']}` | "
                    f"{'; '.join(item['errors'])} |"
                    for item in labels["invalid_rows"][:50]
                ],
            ]
        )
    else:
        lines.append("无字段级缺失。")
    lines.extend(
        [
            "",
            "## 解释边界",
            "",
            *[f"- {item}" for item in report["limitations"]],
            "",
        ]
    )
    return "\n".join(lines)


def load_features(feature_dir: str | Path) -> list[dict[str, Any]]:
    return [json.loads(p.read_text(encoding="utf-8"))
            for p in sorted(Path(feature_dir).glob("*.json"))]


def objects_full(feature: dict[str, Any]) -> list[dict[str, Any]]:
    """把一台固件的全部静态特征当作锚点证据集合（留一验证用）。"""
    out = [{"kind": "file", "value": item["sha256"], "path": item["path"],
            "evidence_refs": []} for item in feature.get("files", [])]
    for c in feature.get("certs", []):
        out.append({"kind": "cert", "value": c["spki_sha256"], "path": c.get("path"),
                    "evidence_refs": []})
        if c.get("subject"):
            out.append({"kind": "cert_id",
                        "value": cert_identity(c["subject"], c.get("issuer", "")),
                        "path": c.get("path"), "evidence_refs": []})
    out.append({"kind": "endpoint", "value": list(feature.get("endpoints", [])),
                "path": None, "evidence_refs": []})
    out.append({"kind": "cred", "value": cred_hash(feature.get("cred_templates", [])),
                "path": "etc/passwd", "evidence_refs": []})
    out.append({"kind": "sdk", "value": list(feature.get("sdk_tokens", [])),
                "path": None, "evidence_refs": []})
    return out


def objects_files_only(feature: dict[str, Any]) -> list[dict[str, Any]]:
    return [{"kind": "file", "value": item["sha256"], "path": item["path"],
             "evidence_refs": []} for item in feature.get("files", [])]


def objects_certs_only(feature: dict[str, Any]) -> list[dict[str, Any]]:
    return [{"kind": "cert", "value": c["spki_sha256"], "path": c.get("path"),
             "evidence_refs": []} for c in feature.get("certs", [])]


def baseline_model_prefix(feature: dict[str, Any],
                          index: dict[str, Any]) -> dict[str, Any]:
    """基线 1：型号字符串同前缀即判同族。"""
    prefix = str(feature.get("model") or "").split("-")[0]
    results = []
    for fw in index["firmwares"]:
        if fw["id"] == feature["firmware_id"]:
            continue
        if str(fw.get("model") or "").split("-")[0] != prefix:
            continue
        results.append({"firmware_id": fw["id"], "family": fw["family"],
                        "model": fw["model"], "level": "likely",
                        "shared": [], "evidence_refs": [], "action": "monitor"})
    return {"anchor": feature["firmware_id"], "anchor_family": feature.get("family"),
            "results": results, "summary": {"confirmed": 0, "likely": len(results),
                                            "possible": 0}}


def _score(records: Sequence[tuple[str, str, str, bool]], labels: dict[str, str],
           families: dict[str, str]) -> dict[str, Any]:
    """records: (anchor_id, candidate_id, level, has_provenance)。

    负样本族（OpenWrt）之间不算同族正样本，也不互相计入误报；它们只用于衡量
    “厂商族 → 负样本”和“负样本 → 厂商族”的误判。
    """
    pos_pairs = neg_pairs = 0
    hit_pos: set[tuple[str, str]] = set()
    tp = {level: 0 for level in rules.LEVELS}
    fp = {level: 0 for level in rules.LEVELS}
    provenance_ok = 0
    for anchor, cand, level, has_prov in records:
        fa, fb = families.get(anchor), families.get(cand)
        if fa in NEGATIVE_FAMILIES and fb in NEGATIVE_FAMILIES:
            continue
        same = fa == fb and fa not in NEGATIVE_FAMILIES
        if same:
            hit_pos.add((anchor, cand))
        if level in tp:
            if same:
                tp[level] += 1
            else:
                fp[level] += 1
        if has_prov:
            provenance_ok += 1
    ids = sorted(families)
    for a in ids:
        for b in ids:
            if a == b:
                continue
            fa, fb = families[a], families[b]
            if fa == fb and fa not in NEGATIVE_FAMILIES:
                pos_pairs += 1
            elif fa in NEGATIVE_FAMILIES and fb in NEGATIVE_FAMILIES:
                continue
            else:
                neg_pairs += 1
    all_tp = sum(tp.values())
    all_fp = sum(fp.values())
    precision = {lvl: (tp[lvl] / (tp[lvl] + fp[lvl]) if tp[lvl] + fp[lvl] else None)
                 for lvl in rules.LEVELS}
    precision["any"] = all_tp / (all_tp + all_fp) if all_tp + all_fp else None
    recall = len(hit_pos) / pos_pairs if pos_pairs else None
    return {
        "pairs_positive": pos_pairs,
        "pairs_negative": neg_pairs,
        "confusion": {lvl: {"tp": tp[lvl], "fp": fp[lvl]} for lvl in rules.LEVELS},
        "precision": precision,
        "recall": recall,
        "predictions": all_tp + all_fp,
        "provenance_coverage": (provenance_ok / (all_tp + all_fp)) if (all_tp + all_fp) else None,
        "cross_family_fp_rate": all_fp / neg_pairs if neg_pairs else None,
    }


def _run(index: dict[str, Any], features: Iterable[dict[str, Any]], families: dict[str, str],
         builder: Callable[[dict[str, Any]], Sequence[dict[str, Any]]]) -> list[tuple[str, str, str, bool]]:
    out: list[tuple[str, str, str, bool]] = []
    for fw in features:
        res = impact_from_objects(fw, builder(fw), index)
        for item in res["results"]:
            prov = any(s.get("path") or s.get("value") for s in item["shared"])
            out.append((fw["firmware_id"], item["firmware_id"], item["level"], prov))
    return out


def evaluate(feature_dir: str | Path, labels: dict[str, str],
             index: dict[str, Any]) -> dict[str, Any]:
    features = load_features(feature_dir)
    families = {f["firmware_id"]: labels.get(f["firmware_id"], f.get("family"))
                for f in features}
    full = _score(_run(index, features, families, objects_full), labels, families)
    file_only = _score(_run(index, features, families, objects_files_only), labels, families)
    cert_only = _score(_run(index, features, families, objects_certs_only), labels, families)
    prefix_records = []
    for fw in features:
        res = baseline_model_prefix(fw, index)
        for item in res["results"]:
            prefix_records.append((fw["firmware_id"], item["firmware_id"], item["level"], False))
    baselines = {
        "model_prefix": _score(prefix_records, labels, families),
        "file_hash_only": file_only,
        "cert_only": cert_only,
    }
    per_family: dict[str, dict[str, Any]] = {}
    for fid, fam in families.items():
        if fam in NEGATIVE_FAMILIES:
            continue
        members = [f for f, g in families.items() if g == fam and f != fid]
        if not members:
            continue
        res = impact_from_objects(next(f for f in features if f["firmware_id"] == fid),
                                  objects_full(next(f for f in features
                                                    if f["firmware_id"] == fid)), index)
        hit = {r["firmware_id"] for r in res["results"]} & set(members)
        per_family[fam] = {
            "anchors": per_family.get(fam, {}).get("anchors", 0) + 1,
            "anchor_member_pairs": per_family.get(fam, {}).get("anchor_member_pairs", 0) + len(members),
            "hit_pairs": per_family.get(fam, {}).get("hit_pairs", 0) + len(hit),
        }
    return {
        "corpus": {"firmware": len(features), "families": len(set(families.values()))},
        "labels": families,
        "full": full,
        "baselines": baselines,
        "per_family": per_family,
        "notes": [
            "留一验证用锚点自身静态特征作为证据集合；A2 的运行期 evidence.json 单点案例见 impact_A2.json",
            "每条结论最多取前 20 个候选，被截断的候选不计入召回",
        ],
    }


def _pct(value: float | None) -> str:
    return "N/A" if value is None else f"{value * 100:.1f}%"


def build_report(result: dict[str, Any], index: dict[str, Any]) -> str:
    full = result["full"]
    lines = [
        "# 同族影响面评测报告（自动生成）",
        "",
        "> 由 `python -m src.family eval` 生成；数字只从 `eval.json` 取，不手写。",
        "",
        "## 1 语料",
        "",
        f"- 固件 {result['corpus']['firmware']} 台，族 {result['corpus']['families']} 个",
        f"- 文件哈希 {index['stats']['file_hash_count']} 个，其中跨固件共享 "
        f"{index['stats']['file_hash_shared']} 个",
        f"- 证书 {index['stats']['cert_count']} 个",
        "",
        "## 2 规则",
        "",
        "| 共享物 | 匹配 | 等级 |",
        "|---|---|---|",
        "| 文件 SHA-256（≥2 个共享，同厂商） | 精确相等 | 确认 |",
        "| 单个共享文件 | 精确相等 | 可能（仅线索） |",
        "| 证书 SPKI | 精确相等 | 很可能 |",
        "| 证书身份（subject+issuer，同厂商、排除公共根 CA） | 精确相等 | 很可能 |",
        "| 端点集合 | 共同域名≥2 且 Jaccard≥0.6 | 很可能 |",
        "| 口令模板 | 模板哈希相等 | 很可能 |",
        "| SDK/组件版本 | 只作排查提示，不出结论 | — |",
        "",
        "## 3 留一验证",
        "",
        f"- 同族正样本对 {full['pairs_positive']}，跨族负样本对 {full['pairs_negative']}",
        f"- 预测总数 {full['predictions']}",
        "",
        "| 档位 | TP | FP | 精确率 |",
        "|---|---|---|---|",
    ]
    for level in rules.LEVELS:
        conf = full["confusion"][level]
        lines.append(f"| {level} | {conf['tp']} | {conf['fp']} | "
                     f"{_pct(full['precision'][level])} |")
    lines += [
        f"| 任意档 | {sum(c['tp'] for c in full['confusion'].values())} | "
        f"{sum(c['fp'] for c in full['confusion'].values())} | {_pct(full['precision']['any'])} |",
        "",
        f"- 总体召回率：{_pct(full['recall'])}",
        f"- 出处覆盖率：{_pct(full['provenance_coverage'])}",
        f"- 说明：很可能档命中 {full['confusion']['likely']['tp']} 例，样本量小，按比例解读时需注明 n",
        f"- 跨族误报率：{_pct(full['cross_family_fp_rate'])}",
        "",
        "## 4 基线对比",
        "",
        "| 方案 | 精确率(任意档) | 召回率 | 跨族误报率 |",
        "|---|---|---|---|",
        f"| 完整规则 | {_pct(full['precision']['any'])} | {_pct(full['recall'])} | "
        f"{_pct(full['cross_family_fp_rate'])} |",
    ]
    for name, base in result["baselines"].items():
        lines.append(f"| {name} | {_pct(base['precision']['any'])} | {_pct(base['recall'])} | "
                     f"{_pct(base['cross_family_fp_rate'])} |")
    lines += [
        "",
        "## 5 分族召回",
        "",
        "| 族 | 锚点数 | 锚点-同族对 | 命中 | 召回 |",
        "|---|---|---|---|---|",
    ]
    for fam, item in sorted(result["per_family"].items()):
        pairs = item["anchor_member_pairs"]
        rate = item["hit_pairs"] / pairs if pairs else None
        lines.append(f"| {fam} | {item['anchors']} | {pairs} | {item['hit_pairs']} | "
                     f"{_pct(rate)} |")
    lines += [
        "",
        "## 6 限制",
        "",
        "- 只用静态特征做留一验证；运行期证据只在 A2 上单点验证。",
        "- 固件加密/无文件系统者不计入分母（见 corpus.csv 的 unpack_status）。",
        "- 共享 SDK 只给“可能”，不作为处置依据。",
        "",
    ]
    return "\n".join(lines)
