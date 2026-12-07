"""§4.3 查询：锚点证据 → 同族影响面候选，每条结论带共享物与出处。"""

from __future__ import annotations

import re
from typing import Any, Iterable, Sequence

from src.family import rules
from src.family.index import cred_hash

__all__ = ["anchor_objects", "impact", "path_from_raw_ref"]

_MAX_CANDIDATES = 20
_RAW_REF_SPLIT = re.compile(r"[:@]")


def path_from_raw_ref(raw_ref: str) -> str:
    """把 raw_ref（如 ``etc/httpd.ini:2`` 或 ``usr/sbin/eventd@0x22690``）切成路径。"""
    return _RAW_REF_SPLIT.split(raw_ref.strip(), 1)[0].lstrip("/")


def anchor_objects(feature: dict[str, Any],
                   evidence: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    """把锚点证据映射成共享物查询条件（§4.3 第 1 步）。

    文件类证据按 raw_ref 指到的路径取该文件的 SHA-256；端点/口令类证据取整台固件的
    端点集合与口令模板哈希。锚点自身证书作为“很可能”线索一并查询（evidence_refs 为空，
    在输出里标注来源为证书）。
    """
    by_path = {item["path"]: item["sha256"] for item in feature.get("files", [])}
    out: list[dict[str, Any]] = []
    for ev in evidence:
        kind = rules.object_for_check(ev["check_code"])
        ref = ev.get("id")
        if kind == "file":
            path = path_from_raw_ref(ev.get("raw_ref", ""))
            sha = by_path.get(path)
            if sha:
                out.append({"kind": "file", "value": sha, "path": path,
                            "evidence_refs": [ref]})
        elif kind == "endpoint":
            out.append({"kind": "endpoint", "value": list(feature.get("endpoints", [])),
                        "path": None, "evidence_refs": [ref]})
        elif kind == "cred":
            out.append({"kind": "cred",
                        "value": cred_hash(feature.get("cred_templates", [])),
                        "path": "etc/passwd", "evidence_refs": [ref]})
    for cert in feature.get("certs", []):
        out.append({"kind": "cert", "value": cert["spki_sha256"],
                    "path": cert.get("path"), "evidence_refs": []})
    return out


def _hits(index: dict[str, Any], anchor_id: str, obj: dict[str, Any],
          vendor_of: dict[str, str] | None = None) -> Iterable[tuple[str, dict[str, Any]]]:
    kind, value = obj["kind"], obj["value"]
    anchor_vendor = (vendor_of or {}).get(anchor_id)
    if kind == "file":
        for fid, path in index["files"].get(value, []):
            if fid == anchor_id:
                continue
            # 文件哈希只在同厂商内作同族证据：跨厂商的同哈希文件是 SDK/工具链公共件
            if vendor_of and anchor_vendor and vendor_of.get(fid) != anchor_vendor:
                continue
            yield fid, {"type": "file", "value": value, "path": path}
    elif kind == "cert":
        for fid, path, method in index["certs"].get(value, []):
            if fid != anchor_id:
                yield fid, {"type": "cert", "value": value, "path": path,
                            "method": method}
    elif kind == "cred":
        for fid in index["creds"].get(value, []):
            if fid != anchor_id:
                yield fid, {"type": "cred", "value": value[:16], "path": obj.get("path")}
    elif kind == "endpoint":
        mine = list(value)
        for fid, theirs in index["endpoints"].items():
            if fid == anchor_id:
                continue
            if rules.endpoint_match(mine, theirs):
                yield fid, {"type": "endpoint", "value": None, "path": None,
                            "shared": sorted(set(mine) & set(theirs))[:5],
                            "jaccard": round(rules.jaccard(mine, theirs), 3)}
    # SDK/组件令牌只作排查提示，不单独产出候选（计划 §4.2：不单独触发处置）。


def impact(feature: dict[str, Any], evidence: Sequence[dict[str, Any]],
           index: dict[str, Any], top: int = _MAX_CANDIDATES) -> dict[str, Any]:
    """按 §4.3 输出同族影响面：锚点整份指纹参与匹配，证据只用来标出处。

    早期实现只查证据点到的那个文件，实测会漏掉"同族不同版本二进制已换"的情况
    （例如 A2 1.07.102 与 1.06.01 的 httpd 哈希不同，但整份指纹 90% 相同）。
    """
    refs_by_path: dict[str, list[str]] = {}
    for ev in evidence:
        refs_by_path.setdefault(path_from_raw_ref(ev.get("raw_ref", "")), []).append(
            ev.get("id"))
    objects: list[dict[str, Any]] = []
    for item in feature.get("files", []):
        objects.append({"kind": "file", "value": item["sha256"], "path": item["path"],
                        "evidence_refs": refs_by_path.get(item["path"], [])})
    objects += [{"kind": "cert", "value": c["spki_sha256"], "path": c.get("path"),
                 "evidence_refs": []} for c in feature.get("certs", [])]
    objects.append({"kind": "endpoint", "value": list(feature.get("endpoints", [])),
                    "path": None, "evidence_refs": []})
    objects.append({"kind": "cred",
                    "value": cred_hash(feature.get("cred_templates", [])),
                    "path": "etc/passwd", "evidence_refs": []})
    return impact_from_objects(feature, objects, index, top=top)


def impact_from_objects(feature: dict[str, Any], objects: Sequence[dict[str, Any]],
                        index: dict[str, Any], top: int = _MAX_CANDIDATES) -> dict[str, Any]:
    """给定共享物查询条件，产出候选；评测与基线都复用这里，保证口径一致。"""
    anchor_id = feature["firmware_id"]
    info = {f["id"]: f for f in index["firmwares"]}
    acc: dict[str, dict[str, Any]] = {}
    vendor_of = {f["id"]: str(f.get("vendor") or "") for f in index["firmwares"]}
    for obj in objects:
        for fid, shared in _hits(index, anchor_id, obj, vendor_of):
            item = acc.setdefault(fid, {"kinds": set(), "shared": [], "refs": [],
                                        "file_hashes": set()})
            item["kinds"].add(obj["kind"])
            if obj["kind"] == "file":
                item["file_hashes"].add(obj["value"])
                if len(item["file_hashes"]) >= 2:
                    item["kinds"].add("file2")
            if len(item["shared"]) < 8:
                item["shared"].append(shared)
            item["refs"].extend(r for r in obj["evidence_refs"] if r not in item["refs"])
    results = []
    for fid, item in acc.items():
        level = rules.best_level(item["kinds"])
        if level is None:
            continue
        results.append({
            "firmware_id": fid,
            "family": info.get(fid, {}).get("family"),
            "model": info.get(fid, {}).get("model"),
            "level": level,
            "shared": item["shared"],
            "evidence_refs": item["refs"],
            "action": rules.action_for(level),
        })
    results.sort(key=lambda r: (-rules.LEVEL_RANK[r["level"]], -len(r["shared"]), r["firmware_id"]))
    results = results[:top]
    summary = {level: sum(1 for r in results if r["level"] == level) for level in rules.LEVELS}
    return {
        "anchor": anchor_id,
        "anchor_family": feature.get("family"),
        "rule_version": 1,
        "results": results,
        "summary": summary,
    }
