"""RFC 8520 MUD 文件生成与校验。"""

from __future__ import annotations

import ipaddress
import json
import re
from datetime import datetime
from typing import Any, Iterable
from urllib.parse import urlparse

from src.policy import Endpoint
from src.schema import Firmware

__all__ = ["build_mud_file", "render_mud_json", "validate_mud_structure"]

_SAFE_ID = re.compile(r"[^a-z0-9-]+")
_ACL_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$")
_DATE_TIME = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$"
)
_PROTOCOLS = {"http": 6, "https": 6, "tcp": 6, "udp": 17}
_ACL_TYPES = {"ipv4-acl-type": (4, "ipv4"), "ipv6-acl-type": (6, "ipv6")}
_TRANSPORT = {6: "tcp", 17: "udp"}
_DIRECTIONS = {"from-device", "to-device"}
_FORWARDING = {"accept", "drop"}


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


def _parse_mud_url(value: Any) -> str:
    try:
        parsed = urlparse(value) if isinstance(value, str) else None
    except ValueError:
        parsed = None
    if parsed is None or parsed.scheme != "https" or not parsed.netloc:
        raise ValueError("mud_url 必须是带主机的 HTTPS URL")
    return value


def _parse_optional_mud_signature(value: Any) -> str | None:
    if value is None:
        return None
    return _parse_mud_url(value)


def _parse_last_update(value: Any) -> str:
    if not isinstance(value, str) or not _DATE_TIME.fullmatch(value):
        raise ValueError("last_update 必须是带时区的 ISO 8601 时间")
    try:
        datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise ValueError("last_update 必须是 ISO 8601 时间") from None
    return value


def _validate_header(mud_url: str, last_update: str, cache_validity_hours: int) -> None:
    _parse_mud_url(mud_url)
    _parse_last_update(last_update)
    if (
        isinstance(cache_validity_hours, bool)
        or not isinstance(cache_validity_hours, int)
        or not 1 <= cache_validity_hours <= 168
    ):
        raise ValueError("cache_validity_hours 必须在 1..168")


def _build_aces(
    endpoints: list[Endpoint], forwarding: str
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    from_aces = [
        {
            "name": f"from-{index}",
            "matches": _endpoint_match(endpoint, "from"),
            "actions": {"forwarding": forwarding},
        }
        for index, endpoint in enumerate(endpoints)
    ]
    to_aces = [
        {
            "name": f"to-{index}",
            "matches": _endpoint_match(endpoint, "to"),
            "actions": {"forwarding": forwarding},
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
    forwarding: str = "accept",
    mud_signature_url: str | None = None,
) -> dict[str, Any]:
    """根据出向端点生成 RFC 8520 v1 MUD JSON。"""
    _validate_header(mud_url, last_update, cache_validity_hours)
    if forwarding not in _FORWARDING:
        raise ValueError("forwarding 必须是 accept 或 drop")
    normalized = _normalize_endpoints(endpoints)
    slug = _slug(firmware.id)
    from_name = f"mud-{slug}-from"
    to_name = f"mud-{slug}-to"
    from_aces, to_aces = _build_aces(normalized, forwarding)

    header: dict[str, Any] = {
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
    }
    if mud_signature_url is not None:
        header["mud-signature"] = _parse_optional_mud_signature(mud_signature_url)
    document: dict[str, Any] = {
        "ietf-mud:mud": header,
        "ietf-access-control-list:acls": {
            "acl": [_build_acl(from_name, from_aces), _build_acl(to_name, to_aces)]
        },
    }
    validate_mud_structure(document)
    return document


def _require_mapping(container: dict[str, Any], key: str, field: str) -> dict[str, Any]:
    value = container.get(key)
    if not isinstance(value, dict):
        raise ValueError(f"{field} 必须是对象")
    return value


def _require_list(container: dict[str, Any], key: str, field: str) -> list[Any]:
    value = container.get(key)
    if not isinstance(value, list) or not value:
        raise ValueError(f"{field} 必须是非空列表")
    return value


def _validate_name(value: Any, field: str) -> str:
    if not isinstance(value, str) or not _ACL_NAME.fullmatch(value):
        raise ValueError(f"{field} 必须是 1..64 位字母、数字或 . _ : -")
    return value


def _validate_header_fields(mud: dict[str, Any]) -> None:
    version = mud.get("mud-version")
    if (
        isinstance(version, bool)
        or not isinstance(version, int)
        or version != 1
    ):
        raise ValueError("mud-version 必须为整数 1")
    _parse_mud_url(mud.get("mud-url"))
    _parse_optional_mud_signature(mud.get("mud-signature"))
    _parse_last_update(mud.get("last-update"))
    if "cache-validity" in mud:
        cache = mud["cache-validity"]
        if (
            isinstance(cache, bool)
            or not isinstance(cache, int)
            or not 1 <= cache <= 168
        ):
            raise ValueError("cache-validity 必须在 1..168")
    if mud.get("is-supported") is not True:
        raise ValueError("is-supported 必须为 true")


def _policy_refs(mud: dict[str, Any], policy_name: str) -> list[str]:
    policy = _require_mapping(mud, policy_name, policy_name)
    access_lists = _require_mapping(policy, "access-lists", f"{policy_name}.access-lists")
    refs = _require_list(access_lists, "access-list", f"{policy_name}.access-list")
    names: list[str] = []
    for index, item in enumerate(refs):
        if not isinstance(item, dict):
            raise ValueError(f"{policy_name}.access-list[{index}] 必须是对象")
        names.append(
            _validate_name(
                item.get("name"),
                f"{policy_name}.access-list[{index}].name",
            )
        )
    if len(names) != len(set(names)):
        raise ValueError(f"{policy_name} 包含重复 ACL 引用")
    return names


def _expected_match_keys(acl_type: str, policy_direction: str) -> tuple[str, str, str]:
    if acl_type == "ipv4-acl-type":
        if policy_direction == "from":
            return "ipv4", "ietf-acldns:dst-dnsname", "destination-ipv4-network"
        return "ipv4", "ietf-acldns:src-dnsname", "source-ipv4-network"
    if policy_direction == "from":
        return "ipv6", "ietf-acldns:dst-dnsname", "destination-ipv6-network"
    return "ipv6", "ietf-acldns:src-dnsname", "source-ipv6-network"


def _validate_port(transport: dict[str, Any], key: str, field: str) -> None:
    other = "source-port" if key == "destination-port" else "destination-port"
    if other in transport:
        raise ValueError(f"{field} 不能同时声明 source-port 和 destination-port")
    port = transport.get(key)
    if not isinstance(port, dict):
        raise ValueError(f"{field}.{key} 必须是对象")
    operator = port.get("operator", "eq")
    value = port.get("port")
    if operator != "eq":
        raise ValueError(f"{field}.operator 当前只接受 eq")
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 65535:
        raise ValueError(f"{field}.port 必须在 1..65535")


def _validate_ace_matches(
    matches: dict[str, Any], acl_type: str, policy_direction: str
) -> None:
    if acl_type not in _ACL_TYPES:
        raise ValueError("ACL type 只支持 ipv4-acl-type 或 ipv6-acl-type")
    address_version, l3_key = _ACL_TYPES[acl_type]
    l3 = _require_mapping(matches, l3_key, f"matches.{l3_key}")
    for other in {"ipv4", "ipv6"} - {l3_key}:
        if other in matches:
            raise ValueError("ACL type 与 L3 匹配容器不一致")
    if "eth" in matches:
        raise ValueError("ipv4/ipv6 ACL 不得包含 Ethernet 匹配容器")
    protocol = l3.get("protocol")
    if isinstance(protocol, bool) or not isinstance(protocol, int):
        raise ValueError("protocol 必须是 TCP(6) 或 UDP(17)")
    transport_key = _TRANSPORT.get(protocol)
    if transport_key is None:
        raise ValueError("protocol 必须是 TCP(6) 或 UDP(17)")
    for other in {"tcp", "udp", "icmp"} - {transport_key}:
        if other in matches:
            raise ValueError("protocol 与 TCP/UDP 容器不一致")
    transport = _require_mapping(matches, transport_key, f"matches.{transport_key}")

    direction = transport.get("ietf-mud:direction-initiated")
    if transport_key == "udp":
        if direction is not None:
            raise ValueError("ietf-mud:direction-initiated 只能用于 TCP")
        port_key = "destination-port" if policy_direction == "from" else "source-port"
    else:
        if direction not in _DIRECTIONS:
            raise ValueError("TCP 必须声明合法的 ietf-mud:direction-initiated")
        outbound = direction == "from-device"
        port_key = (
            "destination-port"
            if (policy_direction == "from") == outbound
            else "source-port"
        )
    _validate_port(transport, port_key, f"matches.{transport_key}")

    _, dns_key, network_key = _expected_match_keys(acl_type, policy_direction)
    opposite_direction = "to" if policy_direction == "from" else "from"
    _, opposite_dns, opposite_network = _expected_match_keys(
        acl_type, opposite_direction
    )
    if opposite_dns in l3 or opposite_network in l3:
        raise ValueError(f"{policy_direction}-device ACL 声明了错误方向的远端字段")
    present = [key for key in (dns_key, network_key) if key in l3]
    if len(present) != 1:
        raise ValueError(f"{policy_direction}-device ACL 必须仅声明一个远端匹配字段")
    value = l3[present[0]]
    if not isinstance(value, str) or not value or any(ch.isspace() for ch in value):
        raise ValueError(f"{present[0]} 必须是有效主机名或网络")
    if present[0] == network_key:
        try:
            network = ipaddress.ip_network(value, strict=False)
        except ValueError:
            raise ValueError(f"{network_key} 必须是有效网络") from None
        if network.version != address_version:
            raise ValueError(f"{network_key} 的地址版本与 ACL type 不一致")
    elif "/" in value:
        raise ValueError(f"{dns_key} 必须是主机名")


def _validate_acl(acl: dict[str, Any], policy_direction: str) -> str:
    name = _validate_name(acl.get("name"), "ACL name")
    acl_type = acl.get("type")
    if acl_type not in _ACL_TYPES:
        raise ValueError("ACL type 只支持 ipv4-acl-type 或 ipv6-acl-type")
    aces = _require_mapping(acl, "aces", f"ACL {name}.aces")
    entries = _require_list(aces, "ace", f"ACL {name}.aces.ace")
    names: list[str] = []
    for index, ace in enumerate(entries):
        if not isinstance(ace, dict):
            raise ValueError(f"ACL {name}.ace[{index}] 必须是对象")
        names.append(_validate_name(ace.get("name"), f"ACL {name}.ace[{index}].name"))
        matches = _require_mapping(ace, "matches", f"ACL {name}.ace[{index}].matches")
        actions = _require_mapping(ace, "actions", f"ACL {name}.ace[{index}].actions")
        if actions.get("forwarding") not in _FORWARDING:
            raise ValueError("ACE actions.forwarding 必须是 accept 或 drop")
        _validate_ace_matches(matches, acl_type, policy_direction)
    if len(names) != len(set(names)):
        raise ValueError(f"ACL {name} 包含重复 ACE 名称")
    return name


def validate_mud_structure(document: dict[str, Any]) -> None:
    """校验输出契约使用的 RFC 8520 v1 MUD/ACL 结构、字段与方向语义。"""
    if not isinstance(document, dict):
        raise ValueError("MUD 根节点必须是对象")
    mud = _require_mapping(document, "ietf-mud:mud", "MUD")
    _validate_header_fields(mud)
    refs = {
        "from": _policy_refs(mud, "from-device-policy"),
        "to": _policy_refs(mud, "to-device-policy"),
    }

    acls = _require_mapping(document, "ietf-access-control-list:acls", "MUD ACL")
    entries = _require_list(acls, "acl", "ietf-access-control-list:acls.acl")
    acl_entries: dict[str, list[dict[str, Any]]] = {}
    for index, acl in enumerate(entries):
        if not isinstance(acl, dict):
            raise ValueError(f"acl[{index}] 必须是对象")
        name = _validate_name(acl.get("name"), f"acl[{index}].name")
        acl_entries.setdefault(name, []).append(acl)
    if any(len(items) != 1 for items in acl_entries.values()):
        raise ValueError("MUD 包含重复 ACL 名称")

    referenced = {name for names in refs.values() for name in names}
    missing = referenced - set(acl_entries)
    if missing:
        raise ValueError(f"MUD 策略引用了不存在的 ACL: {sorted(missing)}")
    if set(acl_entries) - referenced:
        raise ValueError("MUD 包含未被 from/to 策略引用的 ACL")
    for policy_direction, names in refs.items():
        for name in names:
            _validate_acl(acl_entries[name][0], policy_direction)


def render_mud_json(document: dict[str, Any]) -> str:
    """输出 UTF-8、缩进稳定、适合入库存证的 MUD JSON。"""
    validate_mud_structure(document)
    return json.dumps(document, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
