"""同族影响面 CLI（计划 §4.5）。

    python -m src.family features --rootfs <dir> --id A2 --vendor D-Link --family DCS \
        --model DCS-960L --version 1.07.102 --out materials/family/features
    python -m src.family index --features materials/family/features --out materials/family/index.json
    python -m src.family query --anchor A2 --evidence materials/evidence_sample_a2.json \
        --features materials/family/features --index materials/family/index.json \
        --out materials/family/impact_A2.json
    python -m src.family eval --features materials/family/features --labels materials/family/labels.csv \
        --index materials/family/index.json --out materials/family/eval.json \
        --report materials/family-report.md
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from src.family import eval as eval_mod
from src.family import features as features_mod
from src.family import index as index_mod
from src.family import query as query_mod

__all__ = ["main"]


def _cmd_features(args: argparse.Namespace) -> int:
    meta = {"id": args.id, "vendor": args.vendor, "family": args.family,
            "model": args.model, "version": args.version, "sha256": args.sha256}
    feature = features_mod.extract_features(args.rootfs, meta,
                                            use_openssl=not args.no_openssl)
    path = features_mod.write_feature_file(feature, args.out)
    print(json.dumps({"out": str(path), "files": len(feature["files"])}, ensure_ascii=False))
    return 0


def _cmd_index(args: argparse.Namespace) -> int:
    feats = eval_mod.load_features(args.features)
    if not feats:
        raise SystemExit(f"特征目录为空: {args.features}")
    idx = index_mod.build_index(feats)
    path = index_mod.save_index(idx, args.out)
    print(json.dumps({"out": str(path), "firmware": len(feats),
                      "shared_files": idx["stats"]["file_hash_shared"]}, ensure_ascii=False))
    return 0


def _cmd_query(args: argparse.Namespace) -> int:
    idx = index_mod.load_index(args.index)
    feats = {f["firmware_id"]: f for f in eval_mod.load_features(args.features)}
    if args.anchor not in feats:
        raise SystemExit(f"特征目录里没有锚点 {args.anchor}")
    evidence = json.loads(Path(args.evidence).read_text(encoding="utf-8"))
    ev_items = evidence.get("evidence", evidence if isinstance(evidence, list) else [])
    result = query_mod.impact(feats[args.anchor], ev_items, idx, top=args.top)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=1), encoding="utf-8")
    print(json.dumps({"out": str(out), "summary": result["summary"]}, ensure_ascii=False))
    return 0


def _cmd_eval(args: argparse.Namespace) -> int:
    idx = index_mod.load_index(args.index)
    labels = eval_mod.load_labels(args.labels)
    result = eval_mod.evaluate(args.features, labels, idx)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=1), encoding="utf-8")
    if args.report:
        Path(args.report).write_text(eval_mod.build_report(result, idx), encoding="utf-8")
    print(json.dumps({"out": str(out),
                      "precision_any": result["full"]["precision"]["any"],
                      "recall": result["full"]["recall"]}, ensure_ascii=False))
    return 0


def _cmd_audit(args: argparse.Namespace) -> int:
    report = eval_mod.build_integrity_report(args.features, args.labels)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    if args.report:
        report_path = Path(args.report)
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(
            eval_mod.render_integrity_report(report) + "\n",
            encoding="utf-8",
            newline="\n",
        )
    print(
        json.dumps(
            {
                "out": str(out),
                "firmware": report["corpus"]["firmware_count"],
                "label_valid": report["labels"]["valid"],
                "label_total": report["labels"]["total"],
                "release_ready": report["labels"]["release_ready"],
            },
            ensure_ascii=False,
        )
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="python -m src.family")
    sub = ap.add_subparsers(dest="cmd", required=True)

    f = sub.add_parser("features", help="提取单台固件特征")
    f.add_argument("--rootfs", required=True)
    f.add_argument("--id", required=True)
    f.add_argument("--vendor", default=None)
    f.add_argument("--family", default=None)
    f.add_argument("--model", default=None)
    f.add_argument("--version", default=None)
    f.add_argument("--sha256", default=None)
    f.add_argument("--out", default="materials/family/features")
    f.add_argument("--no-openssl", action="store_true", help="无法调 openssl 时退回整证书哈希")
    f.set_defaults(func=_cmd_features)

    i = sub.add_parser("index", help="建共享物索引")
    i.add_argument("--features", default="materials/family/features")
    i.add_argument("--out", default="materials/family/index.json")
    i.set_defaults(func=_cmd_index)

    q = sub.add_parser("query", help="给定锚点证据输出同族影响面")
    q.add_argument("--anchor", required=True)
    q.add_argument("--evidence", required=True)
    q.add_argument("--features", default="materials/family/features")
    q.add_argument("--index", default="materials/family/index.json")
    q.add_argument("--out", default="materials/family/impact.json")
    q.add_argument("--top", type=int, default=20)
    q.set_defaults(func=_cmd_query)

    e = sub.add_parser("eval", help="留一验证与基线")
    e.add_argument("--features", default="materials/family/features")
    e.add_argument("--labels", default="materials/family/labels.csv")
    e.add_argument("--index", default="materials/family/index.json")
    e.add_argument("--out", default="materials/family/eval.json")
    e.add_argument("--report", default="materials/family-report.md")
    e.set_defaults(func=_cmd_eval)

    a = sub.add_parser("audit", help="审计语料重复簇与标签来源/审批链")
    a.add_argument("--features", default="materials/family/features")
    a.add_argument("--labels", default="materials/family/labels.csv")
    a.add_argument("--out", default="materials/family/integrity.json")
    a.add_argument("--report", default="materials/family/integrity.md")
    a.set_defaults(func=_cmd_audit)
    return ap


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
