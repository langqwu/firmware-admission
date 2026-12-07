"""T2 特征提取：用最小构造根文件系统验证抽取口径与跳过规则。"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from src.family import features as ft


def _make_rootfs(root: Path) -> Path:
    (root / "etc").mkdir(parents=True)
    (root / "usr" / "sbin").mkdir(parents=True)
    (root / "etc" / "passwd").write_text("root:x:0:0:root:/:/bin/sh\nadmin:x:0:0::/:/bin/sh\n",
                                         encoding="utf-8")
    (root / "etc" / "shadow").write_text("root:$1$abc:0:0:99999:7:::\nadmin::0:0:99999:7:::\n",
                                         encoding="utf-8")
    (root / "usr" / "sbin" / "httpd").write_bytes(
        b"BusyBox v1.19.4 (2017) Realtek http://signal.auto.mydlink.com/"
        b" https://cloud.example.net/api\x00" + b"A" * 600)
    (root / "etc" / "httpd.ini").write_text("server=signal.auto.mydlink.com\n" + "x" * 600,
                                            encoding="utf-8")
    (root / "tiny").write_bytes(b"x" * 10)          # 小于 512B，跳过
    (root / "huge.bin").write_bytes(b"x" * (ft.MAX_FILE_BYTES + 1))  # 超过 8MB，跳过
    return root


def test_extract_core_fields(tmp_path: Path) -> None:
    root = _make_rootfs(tmp_path / "rootfs")
    got = ft.extract_features(root, {"id": "X1", "vendor": "D-Link", "family": "DCS",
                                     "model": "DCS-960L", "version": "1.0"}, use_openssl=False)
    paths = [item["path"] for item in got["files"]]
    assert "usr/sbin/httpd" in paths
    assert "tiny" not in paths and "huge.bin" not in paths
    assert all(item["size"] >= ft.MIN_FILE_BYTES for item in got["files"])
    assert "signal.auto.mydlink.com" in got["endpoints"]
    assert "cloud.example.net" in got["endpoints"]
    assert any(t.startswith("busybox 1.19.4") for t in got["sdk_tokens"])
    assert "Realtek" in got["sdk_tokens"]


def test_credentials_mark_empty_password_without_leaking(tmp_path: Path) -> None:
    root = _make_rootfs(tmp_path / "rootfs")
    got = ft.extract_features(root, {"id": "X2"}, use_openssl=False)
    assert got["cred_templates"] == ["admin:empty", "root:set"]
    dumped = json.dumps(got, ensure_ascii=False)
    assert "$1$abc" not in dumped


def test_symlink_and_device_dirs_skipped(tmp_path: Path) -> None:
    root = _make_rootfs(tmp_path / "rootfs")
    (root / "dev").mkdir()
    (root / "dev" / "zero").write_bytes(b"0" * 4096)
    target = root / "usr" / "sbin" / "httpd"
    link = root / "usr" / "sbin" / "httpd_link"
    try:
        link.symlink_to(target)
    except OSError:  # Windows 无权限建符号链接时跳过该断言
        link = None
    got = ft.extract_features(root, {"id": "X3"}, use_openssl=False)
    paths = {item["path"] for item in got["files"]}
    assert "dev/zero" not in paths
    if link is not None:
        assert "usr/sbin/httpd_link" not in paths


def test_write_and_load_roundtrip(tmp_path: Path) -> None:
    root = _make_rootfs(tmp_path / "rootfs")
    got = ft.extract_features(root, {"id": "X4"}, use_openssl=False)
    path = ft.write_feature_file(got, tmp_path / "features")
    assert path.name == "X4.json"
    assert ft.load_feature_file(path)["firmware_id"] == "X4"
    assert path.stat().st_size < 200 * 1024


def test_missing_rootfs_raises(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        ft.extract_features(tmp_path / "nope", {"id": "X5"})
