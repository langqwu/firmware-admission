"""T2 跨固件特征提取：从解包后的根文件系统抽五类共享物。

共享物定义与匹配方式见 `materials/计划-同族影响面与语料扩展.md` §4.1/§4.2。
只读、离线：不改动根文件系统，不保存口令明文与私钥内容，单台输出 < 200 KB。
"""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
from pathlib import Path
from typing import Any, Iterable

__all__ = [
    "MAX_ENDPOINTS",
    "extract_features",
    "iter_regular_files",
    "load_feature_file",
    "main",
    "write_feature_file",
]

MAX_FILE_BYTES = 8 * 1024 * 1024
MIN_FILE_BYTES = 512
MAX_ENDPOINTS = 200
MAX_CERTS = 32
_SCAN_BYTES = 4 * 1024 * 1024
_SKIP_DIRS = frozenset({"dev", "proc", "sys", "tmp", "run"})
_CERT_SUFFIXES = frozenset({".pem", ".crt", ".cer", ".der", ".key"})

_URL_RE = re.compile(rb"https?://[A-Za-z0-9][A-Za-z0-9.\-]{2,120}[^\x00-\x20\"'<>\\]{0,80}")
_DOMAIN_RE = re.compile(
    rb"\b(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+"
    rb"(?:com|net|org|cn|io|cc|tv|info|biz|local|lan|top|xyz)\b",
    re.I,
)
_BUSYBOX_RE = re.compile(rb"BusyBox v([0-9][0-9A-Za-z.\-]{2,16})")
_SDK_TOKENS = (
    (rb"Realtek", "Realtek"),
    (rb"Broadcom", "Broadcom"),
    (rb"Qualcomm", "Qualcomm"),
    (rb"MediaTek|MTK", "MediaTek"),
    (rb"Marvell", "Marvell"),
    (rb"Hisilicon|Hi35\d\d", "Hisilicon"),
    (rb"Sigma Designs", "Sigma"),
    (rb"uClinux", "uClinux"),
    (rb"OpenWrt", "OpenWrt"),
)


def iter_regular_files(root: Path) -> Iterable[tuple[str, Path]]:
    """遍历常规文件，跳过设备目录与符号链接。"""
    root = Path(root)
    for path in sorted(root.rglob("*")):
        rel = path.relative_to(root)
        if rel.parts and rel.parts[0] in _SKIP_DIRS:
            continue
        if path.is_symlink() or not path.is_file():
            continue
        yield rel.as_posix(), path


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _cert_spki(path: Path) -> tuple[str, str, str, str] | None:
    """返回 (spki_sha256, method, subject, issuer)；openssl 不可用时退回整证书 DER 的哈希。"""
    for inform in ("PEM", "DER"):
        try:
            pub = subprocess.run(
                ["openssl", "x509", "-inform", inform, "-in", str(path),
                 "-pubkey", "-noout"],
                capture_output=True, timeout=15,
            )
            if pub.returncode != 0 or not pub.stdout:
                continue
            der = subprocess.run(
                ["openssl", "pkey", "-pubin", "-outform", "DER"],
                input=pub.stdout, capture_output=True, timeout=15,
            )
            if der.returncode == 0 and der.stdout:
                return _sha256_bytes(der.stdout), "spki", *_cert_identity(path)
        except (OSError, subprocess.SubprocessError):
            break
    try:
        return _sha256_bytes(path.read_bytes()[:1 << 20]), "cert_der", *_cert_identity(path)
    except OSError:
        return None


def _cert_identity(path: Path) -> tuple[str, str]:
    """证书 subject / issuer 文本，用于"同一张自签证书/同一厂商 CA"的判断。"""
    for inform in ("PEM", "DER"):
        try:
            p = subprocess.run(["openssl", "x509", "-inform", inform, "-in", str(path),
                                "-noout", "-subject", "-issuer"],
                               capture_output=True, timeout=10)
            if p.returncode == 0 and p.stdout:
                text = p.stdout.decode("utf-8", "ignore")
                subject = issuer = ""
                for line in text.splitlines():
                    line = " ".join(line.split())
                    if line.startswith("subject="):
                        subject = line[len("subject="):].strip()
                    elif line.startswith("issuer="):
                        issuer = line[len("issuer="):].strip()
                return subject, issuer
        except (OSError, subprocess.SubprocessError):
            break
    return "", ""


def _read_head(path: Path, limit: int = _SCAN_BYTES) -> bytes:
    try:
        with path.open("rb") as f:
            return f.read(limit)
    except OSError:
        return b""


def _credentials(root: Path) -> list[str]:
    """口令模板：只记 “用户:是否空密码”，不落明文。"""
    out: list[str] = []
    passwd = root / "etc" / "passwd"
    shadow = root / "etc" / "shadow"
    empty_users: set[str] = set()
    if shadow.is_file():
        for line in _read_head(shadow, 1 << 16).decode("utf-8", "ignore").splitlines():
            parts = line.split(":")
            if len(parts) >= 2 and parts[1] in ("", "*", "x"):
                if parts[1] == "":
                    empty_users.add(parts[0])
    if passwd.is_file():
        for line in _read_head(passwd, 1 << 16).decode("utf-8", "ignore").splitlines():
            parts = line.split(":")
            if len(parts) < 2:
                continue
            user = parts[0]
            out.append(f"{user}:{'empty' if user in empty_users else 'set'}")
    return sorted(set(out))


def extract_features(rootfs: str | Path, meta: dict[str, Any],
                     use_openssl: bool = True) -> dict[str, Any]:
    """扫描一个根文件系统，返回单台固件的特征 JSON。"""
    root = Path(rootfs)
    if not root.is_dir():
        raise ValueError(f"rootfs 不存在: {root}")
    files: list[dict[str, Any]] = []
    certs: list[dict[str, Any]] = []
    endpoints: set[str] = set()
    tokens: set[str] = set()
    for rel, path in iter_regular_files(root):
        try:
            size = path.stat().st_size
        except OSError:
            continue
        if MIN_FILE_BYTES <= size <= MAX_FILE_BYTES:
            files.append({"path": rel, "sha256": _sha256_file(path), "size": size})
        is_key = "priv" in path.name.lower() or path.suffix.lower() == ".key"
        if use_openssl and not is_key and path.suffix.lower() in _CERT_SUFFIXES \
                and size <= 64 * 1024:
            got = _cert_spki(path)
            if got:
                certs.append({"spki_sha256": got[0], "method": got[1], "path": rel,
                              "subject": got[2], "issuer": got[3]})
        head = _read_head(path)
        if not head:
            continue
        for m in _URL_RE.finditer(head):
            endpoints.add(m.group(0).decode("latin-1", "ignore").rstrip("/").lower())
        for m in _DOMAIN_RE.finditer(head):
            endpoints.add(m.group(0).decode("latin-1", "ignore").lower())
        m = _BUSYBOX_RE.search(head)
        if m:
            tokens.add("busybox " + m.group(1).decode("latin-1", "ignore"))
        for pattern, name in _SDK_TOKENS:
            if re.search(pattern, head, re.I):
                tokens.add(name)
    return {
        "firmware_id": meta["id"],
        "vendor": meta.get("vendor"),
        "family": meta.get("family"),
        "model": meta.get("model"),
        "version": meta.get("version"),
        "sha256": meta.get("sha256"),
        "files": sorted(files, key=lambda x: x["path"]),
        "certs": certs[:MAX_CERTS],
        "endpoints": sorted(endpoints)[:MAX_ENDPOINTS],
        "cred_templates": _credentials(root),
        "sdk_tokens": sorted(tokens),
        "unpack": {"ok": True, "files": len(files)},
    }


def write_feature_file(feature: dict[str, Any], out_dir: str | Path) -> Path:
    out = Path(out_dir) / f"{feature['firmware_id']}.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(feature, ensure_ascii=False, indent=1), encoding="utf-8")
    return out


def load_feature_file(path: str | Path) -> dict[str, Any]:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def main(argv: list[str] | None = None) -> int:
    import argparse
    import sys

    ap = argparse.ArgumentParser(prog="src.family.features")
    ap.add_argument("--rootfs", required=True)
    ap.add_argument("--id", required=True, dest="firmware_id")
    ap.add_argument("--vendor", default=None)
    ap.add_argument("--family", default=None)
    ap.add_argument("--model", default=None)
    ap.add_argument("--version", default=None)
    ap.add_argument("--sha256", default=None)
    ap.add_argument("--out", required=True, help="输出目录（features/）")
    args = ap.parse_args(argv)
    meta = {"id": args.firmware_id, "vendor": args.vendor, "family": args.family,
            "model": args.model, "version": args.version, "sha256": args.sha256}
    feature = extract_features(args.rootfs, meta)
    path = write_feature_file(feature, args.out)
    print(json.dumps({"out": str(path), "files": len(feature["files"]),
                      "certs": len(feature["certs"]),
                      "endpoints": len(feature["endpoints"])}, ensure_ascii=False),
          file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
