"""§4.2 传播规则：共享物 → 确认 / 很可能 / 可能。

规则表是唯一来源，query 与 eval 都调这里，不各自实现一套判定。
"""

from __future__ import annotations

from typing import Iterable, Sequence

__all__ = [
    "ACTION_BY_LEVEL",
    "ENDPOINT_JACCARD",
    "ENDPOINT_MIN_SHARED",
    "LEVELS",
    "LEVEL_RANK",
    "action_for",
    "best_level",
    "endpoint_match",
    "jaccard",
    "level_for_object",
    "object_for_check",
]

LEVELS: tuple[str, ...] = ("confirmed", "likely", "possible")
LEVEL_RANK = {"confirmed": 3, "likely": 2, "possible": 1}
ACTION_BY_LEVEL = {"confirmed": "block", "likely": "monitor", "possible": "upgrade"}

ENDPOINT_JACCARD = 0.6
ENDPOINT_MIN_SHARED = 2

# 证据类别 → 用它去索引里找的共享物（§4.3 第 1 步）
_OBJECT_BY_CATEGORY = {"CRED": "cred", "UNAUTH": "file", "EGRESS": "endpoint"}

# 共享物 → 等级（§4.2）；"确认" 只给文件哈希，且必须能指到具体路径与锚点证据
_LEVEL_BY_OBJECT = {
    # 校准（2026-12-07）：实测单文件命中在跨族误报里占绝大多数（同 SDK 打包），
    # 故单个共享文件只记「可能」（排查线索），≥2 个共享文件（file2）才记「确认」。
    "file": "possible",
    "file2": "confirmed",
    "cert": "likely",
    # 同一 subject+issuer 的自签证书/厂商 CA：二进制可能已换，但信任锚与部署方式同源
    "cert_id": "likely",
    "endpoint": "likely",
    "cred": "likely",
    "sdk": "possible",
}


def object_for_check(check_code: str) -> str:
    """把 check_code（如 CRED_DEFAULT_ADMIN_WEB）映射到共享物类型。"""
    category = check_code.split("_", 1)[0].upper()
    if category not in _OBJECT_BY_CATEGORY:
        raise ValueError(f"未知 check_code 类别: {check_code}")
    return _OBJECT_BY_CATEGORY[category]


def level_for_object(kind: str) -> str:
    if kind not in _LEVEL_BY_OBJECT:
        raise ValueError(f"未知共享物类型: {kind}")
    return _LEVEL_BY_OBJECT[kind]


def jaccard(a: Iterable[str], b: Iterable[str]) -> float:
    sa, sb = set(a), set(b)
    if not sa or not sb:
        return 0.0
    return len(sa & sb) / len(sa | sb)


def endpoint_match(a: Sequence[str], b: Sequence[str]) -> bool:
    """端点集合匹配：共同域名 ≥ 2 且 Jaccard ≥ 0.6（§4.2）。"""
    sa, sb = set(a), set(b)
    if len(sa & sb) < ENDPOINT_MIN_SHARED:
        return False
    return jaccard(sa, sb) >= ENDPOINT_JACCARD


def best_level(kinds: Iterable[str]) -> str | None:
    """一组共享物命中的最高等级；空集合返回 None（不出结论）。"""
    ranks = [LEVEL_RANK[level_for_object(k)] for k in kinds]
    if not ranks:
        return None
    top = max(ranks)
    return next(level for level, rank in LEVEL_RANK.items() if rank == top)


def action_for(level: str) -> str:
    if level not in ACTION_BY_LEVEL:
        raise ValueError(f"未知等级: {level}")
    return ACTION_BY_LEVEL[level]
