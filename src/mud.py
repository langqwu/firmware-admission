"""RFC 8520 MUD 文件生成与最小结构校验。"""

from __future__ import annotations

import ipaddress
import json
import re
from datetime import datetime
from typing import Any, Iterable

from src.policy import Endpoint
from src.schema import Firmware

__all__ = ["build_mud_file", "render_mud_json", "validate_mud_structure"]

_SAFE_ID = re.compile(r"[^a-z0-9-]+")
_PROTOCOLS = {"http": 6, "https": 6, "tcp": 6, "udp": 17}


def _slug(value: str) -> str:
    slug = _SAFE_ID.sub("-", value.lower()).strip("-")
    if not slug:
        raise ValueError("firmware.id 无法生成 MUD ACL 名称")
    return slug[:40]


def _endpoint_match(endpoint: Endpoint, direction: str) -> dict[str, Any]:
    protocol = _PROTOCOLS[endpoint.scheme]
    try:
        address = ipaddress.ip_address(endpoint.host)
    except ValueError:
        address = None

    ipv4: dict[str, Any] = {"protocol": protocol}
    dns_key = "ietf-acldns:dst-dnsname" if direction == "from" else "ietf-acldns:src-dnsname"
    ip_key = "destination-ipv4-network" if direction == "from" else "source-ipv4-network"
    if address is not None and address.version == 4:
        ipv4[ip_key] = f"{address}/32"
    elif "." not in endpoint.host:
        raise ValueError(f"MUD 端点必须是 IPv4 或域名: {endpoint.host}")
    else:
        ipv4[dns_key] = endpoint.host

    transport: dict[str, Any] = {
        "destination-port" if direction == "from" else "source-port": {
            "operator": "eq",
            "port": endpoint.port,
        }
    }
    if protocol == 6:
        transport["ietf-mud:direction-initiated"] = "from-device"
    transport_key = "tcp" if protocol == 6 else "udp"
    return {"ipv4": ipv4, transport_key: transport}


def _normalize_endpoints(endpoints: Iterable[Endpoint]) -> list[Endpoint]:
    unique = {
        (item.host, item.port, item.scheme): item
        for item in endpoints
    }
    if not unique:
        raise ValueError("MUD 至少需要一个出向端点")
    return sorted(unique.values(), key=lambda item: (item.host, item.port, item.scheme))


def _validate_header(mud_url: str, last_update: str, cache_validity_hours: int) -> None:
    if not mud_url.startswith(("https://", "http://")):
        raise ValueError("mud_url 必须是 http(s) URL")
    try:
        datetime.fromisoformat(last_update.replace("Z", "+00:00"))
    except ValueError:
        raise ValueError("last_update 必须是 ISO 8601 时间") from None
    if not 1 <= cache_validity_hours <= 255:
        raise ValueError("cache_validity_hours 必须在 1..255")


def _build_aces(endpoints: list[Endpoint]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    from_aces = [
        {
            "name": f"from-{index}",
            "matches": _endpoint_match(endpoint, "from"),
            "actions": {"forwarding": "accept"},
        }
        for index, endpoint in enumerate(endpoints)
    ]
    to_aces = [
        {
            "name": f"to-{index}",
            "matches": _endpoint_match(endpoint, "to"),
            "actions": {"forwarding": "accept"},
        }
        for index, endpoint in enumerate(endpoints)
    ]
    return from_aces, to_aces


def _build_acl(name: str, aces: list[dict[str, Any]]) -> dict[str, Any]:
    return {"name": name, "type": "ipv4-acl-type", "aces": {"ace": aces}}


def build_mud_file(
    firmware: Firmware,
    endpoints: Iterable[Endpoint],
    *,
    mud_url: str,
    last_update: str,
    cache_validity_hours: int = 48,
) -> dict[str, Any]:
    """根据出向端点生成 RFC 8520 v1 MUD JSON。"""
    _validate_header(mud_url, last_update, cache_validity_hours)
    normalized = _normalize_endpoints(endpoints)
    slug = _slug(firmware.id)
    from_name = f"mud-{slug}-from"
    to_name = f"mud-{slug}-to"
    from_aces, to_aces = _build_aces(normalized)

    document: dict[str, Any] = {
        "ietf-mud:mud": {
            "mud-version": 1,
            "mud-url": mud_url,
            "last-update": last_update,
            "cache-validity": cache_validity_hours,
            "is-supported": True,
            "systeminfo": f"{firmware.vendor} {firmware.model}",
            "mfg-name": firmware.vendor,
            "model-name": firmware.model,
            "firmware-rev": firmware.version,
            "from-device-policy": {
                "access-lists": {"access-list": [{"name": from_name}]}
            },
            "to-device-policy": {
                "access-lists": {"access-list": [{"name": to_name}]}
            },
        },
        "ietf-access-control-list:acls": {
            "acl": [_build_acl(from_name, from_aces), _build_acl(to_name, to_aces)]
        },
    }
    validate_mud_structure(document)
    return document


def validate_mud_structure(document: dict[str, Any]) -> None:
    """校验生成器产生的最小 RFC 8520 结构；不替代完整 YANG 校验。"""
    mud = document.get("ietf-mud:mud")
    acls = document.get("ietf-access-control-list:acls", {}).get("acl")
    if not isinstance(mud, dict) or not isinstance(acls, list) or not acls:
        raise ValueError("MUD 缺少 ietf-mud:mud 或 ACL 列表")
    if mud.get("mud-version") != 1 or mud.get("is-supported") is not True:
        raise ValueError("MUD 版本必须为 1 且 is-supported=true")

    names = {item.get("name") for item in acls if isinstance(item, dict)}
    for policy_name in ("from-device-policy", "to-device-policy"):
        refs = mud.get(policy_name, {}).get("access-lists", {}).get("access-list", [])
        ref_names = {item.get("name") for item in refs if isinstance(item, dict)}
        if not ref_names or not ref_names <= names:
            raise ValueError(f"{policy_name} 引用了不存在的 ACL")


def render_mud_json(document: dict[str, Any]) -> str:
    """输出 UTF-8、缩进稳定、适合入库存证的 MUD JSON。"""
    validate_mud_structure(document)
    return json.dumps(document, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
