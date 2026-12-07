"""T3 索引：把每台固件的特征 JSON 汇成可反查的共享物表。

索引只存共享物的哈希/取值与“哪个固件的哪个路径”，不存文件内容。
"""

from __future__ import annotations

import hashlib
import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Any, Iterable

from src.config import load_yaml

__all__ = ["INDEX_VERSION", "build_index", "cred_hash", "load_index", "save_index"]

INDEX_VERSION = 2
FAMILY_CONFIG = Path("configs/family.yaml")


@lru_cache(maxsize=1)
def _public_ca_tokens() -> tuple[str, ...]:
    data = load_yaml(FAMILY_CONFIG)
    return tuple(str(t) for t in data.get("public_ca_tokens", []))


def _is_public_ca(subject: str, issuer: str) -> bool:
    text = f"{subject} {issuer}"
    return any(tok.lower() in text.lower() for tok in _public_ca_tokens())


def cert_identity(subject: str, issuer: str) -> str:
    """证书身份哈希：subject+issuer 规范化后的 SHA-256（不含公钥）。"""
    norm = re.sub(r"\s+", "", f"{subject}|{issuer}")
    return hashlib.sha256(norm.encode("utf-8")).hexdigest()


def cred_hash(templates: Iterable[str]) -> str:
    """口令模板集合的哈希：只由“用户:是否空密码”字符串决定。"""
    joined = "\n".join(sorted(templates))
    return hashlib.sha256(joined.encode("utf-8")).hexdigest()


def build_index(features: Iterable[dict[str, Any]]) -> dict[str, Any]:
    firmwares: list[dict[str, Any]] = []
    files: dict[str, list[list[str]]] = {}
    certs: dict[str, list[list[str]]] = {}
    cert_ids: dict[str, list[list[str]]] = {}
    endpoints: dict[str, list[str]] = {}
    creds: dict[str, list[str]] = {}
    sdk: dict[str, list[str]] = {}
    for fw in features:
        fid = fw["firmware_id"]
        firmwares.append({
            "id": fid, "vendor": fw.get("vendor"), "family": fw.get("family"),
            "model": fw.get("model"), "version": fw.get("version"),
            "sha256": fw.get("sha256"), "n_files": len(fw.get("files", [])),
            "n_endpoints": len(fw.get("endpoints", [])),
            "n_certs": len(fw.get("certs", [])),
        })
        for item in fw.get("files", []):
            files.setdefault(item["sha256"], []).append([fid, item["path"]])
        for cert in fw.get("certs", []):
            certs.setdefault(cert["spki_sha256"], []).append(
                [fid, cert.get("path", ""), cert.get("method", "")])
            subject, issuer = cert.get("subject", ""), cert.get("issuer", "")
            if subject and not _is_public_ca(subject, issuer):
                cert_ids.setdefault(cert_identity(subject, issuer), []).append(
                    [fid, cert.get("path", ""), subject[:80]])
        endpoints[fid] = list(fw.get("endpoints", []))
        # 只有“存在空密码账号”的模板才入索引：/etc/passwd 里的 root:set 在全语料
        # 普遍存在，无区分度，入索引会把所有固件连成一张网。
        templates = fw.get("cred_templates", [])
        if any(t.endswith(":empty") for t in templates):
            creds.setdefault(cred_hash(templates), []).append(fid)
        sdk[fid] = list(fw.get("sdk_tokens", []))
    # 区分度过滤（IDF 思路）：同一哈希出现的固件数 ≥ max(4, 20% 语料) 时，视为公共组件
    # （uClibc/libgcc 工具链、Realtek defnodes 网管框架、busybox 等），不作为同族证据。
    # 计划 §5.5 已把「共享 SDK 导致误报」列为固定误差类别，这里在索引层直接剔除。
    limit = max(4, int(round(0.2 * len(firmwares))))
    ubiquitous = {h for h, hits in files.items()
                  if len({x[0] for x in hits}) >= limit}
    for h in ubiquitous:
        del files[h]
    shared_files = sum(1 for v in files.values() if len({x[0] for x in v}) > 1)
    return {
        "version": INDEX_VERSION,
        "firmwares": sorted(firmwares, key=lambda x: x["id"]),
        "files": files,
        "certs": certs,
        "cert_ids": cert_ids,
        "endpoints": endpoints,
        "creds": creds,
        "sdk": sdk,
        "stats": {
            "firmware_count": len(firmwares),
            "file_hash_count": len(files),
            "file_hash_shared": shared_files,
            "file_hash_ubiquitous_dropped": len(ubiquitous),
            "cert_count": len(certs),
            "cert_identity_count": len(cert_ids),
            "family_count": len({f["family"] for f in firmwares}),
        },
    }


def save_index(index: dict[str, Any], path: str | Path) -> Path:
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(index, ensure_ascii=False, separators=(",", ":")),
                   encoding="utf-8")
    return out


def load_index(path: str | Path) -> dict[str, Any]:
    index = json.loads(Path(path).read_text(encoding="utf-8"))
    if index.get("version") != INDEX_VERSION:
        raise ValueError(f"索引版本不匹配: {index.get('version')} != {INDEX_VERSION}")
    return index
