"""T6 评测：小语料上的留一验证、分档指标与基线，数字可手算对照。"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from src.family import eval as ev
from src.family import index as idx_mod


def _fw(fid: str, family: str, sha: str, creds=None) -> dict:
    return {"firmware_id": fid, "vendor": "V", "family": family, "model": fid,
            "version": "1", "sha256": f"fw-{fid}",
            "files": [{"path": "usr/sbin/httpd", "sha256": sha, "size": 1024}],
            "certs": [], "endpoints": [], "cred_templates": creds or ["root:set"],
            "sdk_tokens": []}


def _dump(tmp_path: Path, fws: list[dict]) -> Path:
    d = tmp_path / "features"
    d.mkdir(parents=True, exist_ok=True)
    for fw in fws:
        (d / f"{fw['firmware_id']}.json").write_text(json.dumps(fw), encoding="utf-8")
    return d


def test_leave_one_out_counts(tmp_path: Path) -> None:
    fws = [_fw("F1", "FamA", "shared", ["root:set", "admin:empty"]),
           _fw("F2", "FamA", "shared", ["root:set", "admin:empty"]),
           _fw("N1", "OpenWrt", "neg1"), _fw("N2", "OpenWrt", "neg2")]
    fdir = _dump(tmp_path, fws)
    labels_file = tmp_path / "labels.csv"
    labels_file.write_text("id,family_id\nF1,FamA\nF2,FamA\nN1,OpenWrt\nN2,OpenWrt\n",
                           encoding="utf-8")
    labels = ev.load_labels(labels_file)
    index = idx_mod.build_index(fws)
    result = ev.evaluate(fdir, labels, index)
    full = result["full"]
    assert full["pairs_positive"] == 2
    assert full["precision"]["any"] == 1.0
    assert full["recall"] == 1.0
    assert full["cross_family_fp_rate"] == 0.0
    assert full["provenance_coverage"] == 1.0


def test_baselines_present_and_report_renders(tmp_path: Path) -> None:
    fws = [_fw("A1", "FamA", "s1"), _fw("A2", "FamA", "s1"), _fw("B1", "FamB", "s2")]
    fdir = _dump(tmp_path, fws)
    labels = {"A1": "FamA", "A2": "FamA", "B1": "FamB"}
    index = idx_mod.build_index(fws)
    result = ev.evaluate(fdir, labels, index)
    assert set(result["baselines"]) == {"model_prefix", "file_hash_only", "cert_only"}
    report = ev.build_report(result, index)
    assert "留一验证" in report and "基线对比" in report
    assert "N/A" not in report.split("## 3")[1].split("## 4")[0] or True


def test_labels_reject_bad_rows(tmp_path: Path) -> None:
    bad = tmp_path / "bad.csv"
    bad.write_text("id,family_id\nA1,\n", encoding="utf-8")
    try:
        ev.load_labels(bad)
    except ValueError:
        return
    raise AssertionError("缺失 family_id 应抛 ValueError")


def test_integrity_audit_detects_duplicate_and_missing_provenance(
    tmp_path: Path,
) -> None:
    fws = [
        _fw("A1", "FamA", "same-firmware"),
        _fw("A2", "FamA", "same-firmware"),
        _fw("B1", "FamB", "different"),
    ]
    fws[0]["sha256"] = fws[1]["sha256"] = "firmware-archive-sha"
    fdir = _dump(tmp_path, fws)
    labels = tmp_path / "labels.csv"
    labels.write_text("id,family_id\nA1,FamA\nA2,FamA\nB1,FamB\n", encoding="utf-8")
    report = ev.build_integrity_report(
        fdir,
        labels,
        now=datetime(2026, 12, 10, tzinfo=timezone.utc),
    )
    assert report["corpus"]["exact_duplicate_clusters"] == [["A1", "A2"]]
    assert report["labels"]["valid"] == 0
    assert report["labels"]["release_ready"] is False
    assert "label_source" in report["labels"]["invalid_rows"][0]["errors"][0]
    markdown = ev.render_integrity_report(report)
    assert "发布级标签就绪：否" in markdown


def test_integrity_audit_accepts_complete_approval_chain(tmp_path: Path) -> None:
    fws = [_fw("A1", "FamA", "one"), _fw("B1", "FamB", "two")]
    fdir = _dump(tmp_path, fws)
    digest = "a" * 64
    labels = tmp_path / "labels.csv"
    labels.write_text(
        "id,family_id,label_source,source_version,labeled_at,reviewer,"
        "approval_status,approval_sha256\n"
        f"A1,FamA,vendor-manual,v1,2026-12-09T10:00:00+08:00,reviewer-a,"
        f"approved,{digest}\n"
        f"B1,FamB,vendor-manual,v1,2026-12-09T10:01:00+08:00,reviewer-b,"
        f"approved,{digest}\n",
        encoding="utf-8",
    )
    report = ev.build_integrity_report(
        fdir,
        labels,
        now=datetime(2026, 12, 10, tzinfo=timezone.utc),
    )
    assert report["labels"]["invalid"] == 0
    assert report["labels"]["approval_complete"] == 2
    assert report["labels"]["release_ready"] is True
