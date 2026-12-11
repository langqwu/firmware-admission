"""设备身份多源交叉校验，阻止单一自报字段直接获得准入信任。"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Iterable
from urllib.parse import urlsplit, urlunsplit

__all__ = ["IdentityAssessment", "IdentityClaim", "assess_identity_claims"]

_FIELDS = frozenset(
    {
        "model",
        "vendor",
        "firmware",
        "mud_url",
        "signer_subject",
    }
)
_TRUST_ANCHORS = frozenset({"mud_url", "signer_subject"})
_SPACE = re.compile(r"\s+")


@dataclass(frozen=True)
class IdentityClaim:
    field: str
    value: str
    source: str
    trusted: bool = False

    def __post_init__(self) -> None:
        if self.field not in _FIELDS:
            raise ValueError(f"未知身份字段: {self.field!r}")
        if not self.value.strip():
            raise ValueError("身份字段值不能为空")
        if not self.source.strip():
            raise ValueError("身份来源不能为空")


@dataclass(frozen=True)
class IdentityAssessment:
    status: str
    identity_conflict: bool
    trusted_anchor_present: bool
    conflicts: dict[str, tuple[str, ...]]
    normalized: dict[str, tuple[str, ...]]
    reason: str

    @property
    def normal_access_allowed(self) -> bool:
        return self.status == "verified"


def _normalize(claim: IdentityClaim) -> str:
    value = _SPACE.sub(" ", claim.value.strip())
    if claim.field in {"model", "vendor", "firmware"}:
        return value.casefold()
    if claim.field == "signer_subject":
        return ",".join(part.strip() for part in value.split(","))
    parsed = urlsplit(value)
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        raise ValueError("mud_url 必须是 HTTPS URL")
    host = parsed.hostname.lower()
    port = f":{parsed.port}" if parsed.port else ""
    return urlunsplit(
        (
            "https",
            host + port,
            parsed.path.rstrip("/"),
            parsed.query,
            "",
        )
    )


def assess_identity_claims(claims: Iterable[IdentityClaim]) -> IdentityAssessment:
    """任一字段出现两个不同规范化值即隔离；没有可信锚只能条件观察。"""

    grouped: dict[str, set[str]] = {}
    trusted_anchor = False
    for claim in claims:
        normalized = _normalize(claim)
        grouped.setdefault(claim.field, set()).add(normalized)
        if claim.trusted and claim.field in _TRUST_ANCHORS:
            trusted_anchor = True
    if not grouped:
        raise ValueError("至少需要一条身份声明")
    conflicts = {
        field: tuple(sorted(values))
        for field, values in grouped.items()
        if len(values) > 1
    }
    normalized = {
        field: tuple(sorted(values)) for field, values in grouped.items()
    }
    if conflicts:
        return IdentityAssessment(
            status="quarantine",
            identity_conflict=True,
            trusted_anchor_present=trusted_anchor,
            conflicts=conflicts,
            normalized=normalized,
            reason="多源身份字段冲突: " + ", ".join(sorted(conflicts)),
        )
    if not trusted_anchor:
        return IdentityAssessment(
            status="monitor",
            identity_conflict=False,
            trusted_anchor_present=False,
            conflicts={},
            normalized=normalized,
            reason="身份字段一致，但缺少可信 MUD URL 或证书签名者锚点",
        )
    return IdentityAssessment(
        status="verified",
        identity_conflict=False,
        trusted_anchor_present=True,
        conflicts={},
        normalized=normalized,
        reason="多源身份一致且可信锚存在",
    )
