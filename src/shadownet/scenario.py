"""加载与校验场景 YAML（SN-1）。"""

from __future__ import annotations

import ipaddress
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from src.config import BASELINE_PATH, load_yaml
from src.policy import Endpoint
from src.shadownet.model import (
    CaptureSpec,
    Compliance,
    EgressRule,
    GuestSpec,
    IngressRule,
    Limits,
    RiskConfig,
    Scenario,
    ScenarioMeta,
    Segment,
    ServiceSpec,
)

__all__ = [
    "SCENARIO_DIR",
    "load_scenario",
    "load_scenarios",
    "parse_scenario",
    "validate_scenario",
]

SCENARIO_DIR = Path("configs/scenarios")

_PROFILES = frozenset({"campus_guest", "enterprise_intranet", "residential_guest"})
_ROLES = frozenset({"guest", "management", "services", "internet"})
_ATTACH = frozenset({"firmware", "none"})
_SERVICE_KINDS = frozenset({"dns", "ntp", "http", "https", "onvif", "rtsp", "mqtt"})
_PROTOS = frozenset({"tcp", "udp"})
_UDP_SERVICE_KINDS = frozenset({"dns", "ntp"})
_ACTIONS = frozenset({"allow", "deny"})
_OWNERSHIP = frozenset({"firmae", "external"})
_UNKNOWN_EGRESS = frozenset({"conditional", "deny", "allow"})


def _mapping(value: Any, field: str) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise ValueError(f"{field} 必须是 mapping，收到 {type(value).__name__}")
    return dict(value)


def _list(value: Any, field: str) -> list[Any]:
    if not isinstance(value, list):
        raise ValueError(f"{field} 必须是 list，收到 {type(value).__name__}")
    return value


def _str(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field} 必须是非空字符串，收到 {value!r}")
    return value.strip()


def _optional_str(value: Any, field: str) -> str | None:
    if value is None:
        return None
    return _str(value, field)


def _int(value: Any, field: str, minimum: int | None = None, maximum: int | None = None) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{field} 必须是整数，收到 {value!r}")
    if minimum is not None and value < minimum:
        raise ValueError(f"{field} 必须 >= {minimum}，收到 {value}")
    if maximum is not None and value > maximum:
        raise ValueError(f"{field} 必须 <= {maximum}，收到 {value}")
    return value


def _float(value: Any, field: str, minimum: float = 0.0, maximum: float = 1.0) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{field} 必须是数值，收到 {value!r}")
    number = float(value)
    if not minimum <= number <= maximum:
        raise ValueError(f"{field} 必须在 [{minimum}, {maximum}]，收到 {number}")
    return number


def _choice(value: Any, field: str, allowed: frozenset[str] | set[str]) -> str:
    text = _str(value, field)
    if text not in allowed:
        options = ", ".join(sorted(allowed))
        raise ValueError(f"{field} 只接受 {options}，收到 {text!r}")
    return text


def _ip(value: Any, field: str) -> ipaddress.IPv4Address:
    try:
        parsed = ipaddress.ip_address(_str(value, field))
    except ValueError:
        raise ValueError(f"{field} 不是合法 IP: {value!r}") from None
    if parsed.version != 4:
        raise ValueError(f"{field} 只支持 IPv4: {value!r}")
    return parsed


def _network(value: Any, field: str) -> ipaddress.IPv4Network:
    try:
        parsed = ipaddress.ip_network(_str(value, field), strict=False)
    except ValueError:
        raise ValueError(f"{field} 不是合法 CIDR: {value!r}") from None
    if parsed.version != 4:
        raise ValueError(f"{field} 只支持 IPv4: {value!r}")
    return parsed


def _baseline() -> tuple[set[str], dict[str, float]]:
    data = load_yaml(BASELINE_PATH)
    codes = {str(item["code"]) for item in data["checks"]}
    weights = {str(key): float(value) for key, value in data["weight_mapping"].items()}
    return codes, weights


def _parse_meta(data: Mapping[str, Any], source: str | None) -> ScenarioMeta:
    meta = _mapping(data.get("meta"), "meta")
    scenario_id = _str(meta.get("id"), "meta.id")
    if source is not None and scenario_id != source:
        raise ValueError(f"meta.id 必须与文件名一致: {scenario_id!r} != {source!r}")
    return ScenarioMeta(
        id=scenario_id,
        name=_str(meta.get("name"), "meta.name"),
        version=_int(meta.get("version"), "meta.version", minimum=1),
        profile=_choice(meta.get("profile"), "meta.profile", _PROFILES),
    )


def _parse_guest(data: Mapping[str, Any]) -> GuestSpec:
    guest = _mapping(data.get("guest"), "guest")
    guest_ip = _ip(guest.get("ip"), "guest.ip")
    sink_ip = _ip(guest.get("sink_ip"), "guest.sink_ip")
    if guest_ip == sink_ip:
        raise ValueError("guest.sink_ip 不能等于 guest.ip")
    deny_raw = guest.get("deny_sink_ip")
    unknown_raw = guest.get("unknown_sink_ip")
    deny_sink = _ip(deny_raw, "guest.deny_sink_ip") if deny_raw is not None else None
    unknown_sink = (
        _ip(unknown_raw, "guest.unknown_sink_ip") if unknown_raw is not None else None
    )
    sinks = [ip for ip in (sink_ip, deny_sink, unknown_sink) if ip is not None]
    if len(set(sinks)) != len(sinks):
        raise ValueError("sink_ip / deny_sink_ip / unknown_sink_ip 不能重复")
    return GuestSpec(
        ip=str(guest_ip),
        prefix=_int(guest.get("prefix"), "guest.prefix", minimum=0, maximum=32),
        sink_ip=str(sink_ip),
        tap_pattern=_str(guest.get("tap_pattern"), "guest.tap_pattern"),
        ownership=_choice(guest.get("ownership"), "guest.ownership", _OWNERSHIP),
        deny_sink_ip=str(deny_sink) if deny_sink is not None else None,
        unknown_sink_ip=str(unknown_sink) if unknown_sink is not None else None,
    )


def _parse_segments(data: Mapping[str, Any]) -> tuple[Segment, ...]:
    raw = _list(data.get("segments"), "segments")
    if not raw:
        raise ValueError("segments 不能为空")
    segments: list[Segment] = []
    seen: set[str] = set()
    seen_gateways: set[str] = set()
    networks: list[tuple[str, ipaddress.IPv4Network]] = []
    for index, value in enumerate(raw):
        item = _mapping(value, f"segments[{index}]")
        segment_id = _str(item.get("id"), f"segments[{index}].id")
        if segment_id in seen:
            raise ValueError(f"segments 中 id 重复: {segment_id!r}")
        seen.add(segment_id)
        cidr = _network(item.get("cidr"), f"segments[{index}].cidr")
        gateway = _ip(item.get("gateway"), f"segments[{index}].gateway")
        if gateway not in cidr:
            raise ValueError(f"segments[{index}].gateway 不在 CIDR 内: {gateway}")
        if gateway in {cidr.network_address, cidr.broadcast_address}:
            raise ValueError(f"segments[{index}].gateway 不能是网络或广播地址: {gateway}")
        if str(gateway) in seen_gateways:
            raise ValueError(f"segments 中 gateway 重复: {gateway}")
        for other_id, other_network in networks:
            if cidr.overlaps(other_network):
                raise ValueError(
                    f"segments CIDR 不能重叠: {segment_id}={cidr} 与 "
                    f"{other_id}={other_network}"
                )
        seen_gateways.add(str(gateway))
        networks.append((segment_id, cidr))
        segments.append(
            Segment(
                id=segment_id,
                cidr=str(cidr),
                gateway=str(gateway),
                role=_choice(item.get("role"), f"segments[{index}].role", _ROLES),
                attach=_choice(item.get("attach"), f"segments[{index}].attach", _ATTACH),
            )
        )
    if not any(segment.attach == "firmware" for segment in segments):
        raise ValueError("segments 必须包含 attach=firmware 的网段")
    firmware = [segment for segment in segments if segment.attach == "firmware"]
    if len(firmware) != 1:
        raise ValueError("segments 必须且只能包含一个 attach=firmware 的网段")
    if firmware[0].role != "guest":
        raise ValueError("attach=firmware 的网段 role 必须为 guest")
    return tuple(segments)


def _parse_services(data: Mapping[str, Any]) -> tuple[ServiceSpec, ...]:
    raw = _list(data.get("services"), "services")
    if not raw:
        raise ValueError("services 不能为空")
    services: list[ServiceSpec] = []
    seen: set[str] = set()
    seen_listeners: set[tuple[str, int, str]] = set()
    for index, value in enumerate(raw):
        item = _mapping(value, f"services[{index}]")
        name = _str(item.get("name"), f"services[{index}].name")
        if name in seen:
            raise ValueError(f"services 中 name 重复: {name!r}")
        seen.add(name)
        records = {
            _str(host, f"services[{index}].records 的 key"): str(
                _ip(address, f"services[{index}].records[{host}]")
            )
            for host, address in _mapping(
                item.get("records", {}), f"services[{index}].records"
            ).items()
        }
        routes: list[dict[str, Any]] = []
        for route_index, route_value in enumerate(
            _list(item.get("routes", []), f"services[{index}].routes")
        ):
            route = _mapping(route_value, f"services[{index}].routes[{route_index}]")
            routes.append(
                {
                    "path": _str(route.get("path"), f"services[{index}].routes[{route_index}].path"),
                    "status": _int(
                        route.get("status"),
                        f"services[{index}].routes[{route_index}].status",
                        minimum=100,
                        maximum=599,
                    ),
                }
            )
        listen = str(_ip(item.get("listen"), f"services[{index}].listen"))
        port = _int(item.get("port"), f"services[{index}].port", 1, 65535)
        proto = _choice(item.get("proto"), f"services[{index}].proto", _PROTOS)
        kind = _choice(
            item.get("kind"),
            f"services[{index}].kind",
            _SERVICE_KINDS,
        )
        expected_proto = "udp" if kind in _UDP_SERVICE_KINDS else "tcp"
        if proto != expected_proto:
            raise ValueError(
                f"services[{index}].proto 对 {kind} 必须为 {expected_proto}"
            )
        listener = (listen, port, proto)
        if listener in seen_listeners:
            raise ValueError(f"services 中 listen/port/proto 重复: {listener}")
        seen_listeners.add(listener)
        services.append(
            ServiceSpec(
                name=name,
                listen=listen,
                port=port,
                proto=proto,
                kind=kind,
                records=records,
                routes=tuple(routes),
            )
        )
    return tuple(services)


def _parse_ingress(
    data: Mapping[str, Any], segment_ids: set[str]
) -> tuple[str, tuple[IngressRule, ...]]:
    ingress = _mapping(data.get("ingress"), "ingress")
    default = _choice(ingress.get("default"), "ingress.default", _ACTIONS)
    raw = _list(ingress.get("rules", []), "ingress.rules")
    rules: list[IngressRule] = []
    seen: set[str] = set()
    for index, value in enumerate(raw):
        item = _mapping(value, f"ingress.rules[{index}]")
        rule_id = _str(item.get("id") or f"ingress-{index + 1}", f"ingress.rules[{index}].id")
        if rule_id in seen:
            raise ValueError(f"ingress.rules 中 id 重复: {rule_id!r}")
        seen.add(rule_id)
        src = _str(item.get("src"), f"ingress.rules[{index}].src")
        dst = _str(item.get("dst"), f"ingress.rules[{index}].dst")
        if src not in segment_ids:
            raise ValueError(f"ingress.rules[{index}].src 不在 segments 中: {src!r}")
        if dst not in segment_ids:
            raise ValueError(f"ingress.rules[{index}].dst 不在 segments 中: {dst!r}")
        rules.append(
            IngressRule(
                id=rule_id,
                action=_choice(item.get("action"), f"ingress.rules[{index}].action", _ACTIONS),
                src=src,
                dst=dst,
                proto=_choice(item.get("proto"), f"ingress.rules[{index}].proto", _PROTOS),
                port=_int(item.get("port"), f"ingress.rules[{index}].port", 1, 65535),
            )
        )
    return default, tuple(rules)


def _parse_egress_rules(raw: Any, field: str, action: str) -> tuple[EgressRule, ...]:
    values = _list(raw, field)
    rules: list[EgressRule] = []
    seen: set[str] = set()
    for index, value in enumerate(values):
        item = _mapping(value, f"{field}[{index}]")
        rule_id = _str(item.get("id") or f"{action}-{index + 1}", f"{field}[{index}].id")
        if rule_id in seen:
            raise ValueError(f"{field} 中 id 重复: {rule_id!r}")
        seen.add(rule_id)
        try:
            endpoint = Endpoint(
                host=_str(item.get("host"), f"{field}[{index}].host"),
                port=_int(item.get("port"), f"{field}[{index}].port", 1, 65535),
                scheme=_str(item.get("scheme"), f"{field}[{index}].scheme"),
            )
        except ValueError as exc:
            raise ValueError(f"{field}[{index}] 非法端点: {exc}") from None
        rules.append(
            EgressRule(
                id=rule_id,
                action=action,
                host=endpoint.host,
                port=endpoint.port,
                scheme=endpoint.scheme,
                reason=str(item.get("reason", "")).strip(),
                vendor=_optional_str(item.get("vendor"), f"{field}[{index}].vendor"),
                asn=_optional_str(item.get("asn"), f"{field}[{index}].asn"),
            )
        )
    return tuple(rules)


def _parse_egress(data: Mapping[str, Any]) -> tuple[str, tuple[EgressRule, ...], tuple[EgressRule, ...]]:
    egress = _mapping(data.get("egress"), "egress")
    default = _choice(egress.get("default"), "egress.default", _ACTIONS)
    allow = _parse_egress_rules(egress.get("allow", []), "egress.allow", "allow")
    deny = _parse_egress_rules(egress.get("deny", []), "egress.deny", "deny")
    return default, allow, deny


def _parse_compliance(data: Mapping[str, Any], codes: set[str]) -> Compliance:
    compliance = _mapping(data.get("compliance"), "compliance")
    raw = _list(compliance.get("required_checks", []), "compliance.required_checks")
    required: list[str] = []
    seen: set[str] = set()
    for index, value in enumerate(raw):
        code = _str(value, f"compliance.required_checks[{index}]")
        if code not in codes:
            raise ValueError(f"compliance.required_checks 含未知检查项: {code!r}")
        if code in seen:
            raise ValueError(f"compliance.required_checks 重复: {code!r}")
        seen.add(code)
        required.append(code)
    return Compliance(
        profile=_choice(compliance.get("profile"), "compliance.profile", _PROFILES),
        assurance_min=_float(compliance.get("assurance_min"), "compliance.assurance_min"),
        required_checks=tuple(required),
    )


def _parse_risk(
    data: Mapping[str, Any], codes: set[str], weights: dict[str, float]
) -> RiskConfig:
    risk = _mapping(data.get("risk", {}), "risk")
    raw = _mapping(risk.get("overrides", {}), "risk.overrides")
    overrides: dict[str, dict[str, Any]] = {}
    for code, value in raw.items():
        code = _str(code, "risk.overrides 的 key")
        if code not in codes:
            raise ValueError(f"risk.overrides 含未知检查项: {code!r}")
        item = _mapping(value, f"risk.overrides[{code}]")
        severity = _choice(item.get("severity"), f"risk.overrides[{code}].severity", set(weights))
        weight = _float(item.get("weight"), f"risk.overrides[{code}].weight", minimum=0.0001)
        expected = weights[severity]
        if abs(weight - expected) > 1e-9:
            raise ValueError(
                f"risk.overrides[{code}].weight 必须与 severity 映射一致: {expected}"
            )
        overrides[code] = {"severity": severity, "weight": weight}
    return RiskConfig(
        overrides=overrides,
        unknown_egress=_choice(
            risk.get("unknown_egress", "conditional"), "risk.unknown_egress", _UNKNOWN_EGRESS
        ),
    )


def _parse_capture(data: Mapping[str, Any]) -> CaptureSpec:
    capture = _mapping(data.get("capture", {}), "capture")
    raw = _list(capture.get("ifaces", ["guest_tap"]), "capture.ifaces")
    if not raw:
        raise ValueError("capture.ifaces 不能为空")
    ifaces = tuple(
        _str(value, f"capture.ifaces[{index}]") for index, value in enumerate(raw)
    )
    filter_value = _str(capture.get("filter", "ip or arp"), "capture.filter")
    return CaptureSpec(
        ifaces=ifaces,
        snaplen=_int(capture.get("snaplen", 0), "capture.snaplen", 0, 262144),
        filter=filter_value,
    )


def _parse_limits(data: Mapping[str, Any]) -> Limits:
    limits = _mapping(data.get("limits", {}), "limits")
    return Limits(
        boot_timeout_s=_int(limits.get("boot_timeout_s", 600), "limits.boot_timeout_s", 1, 86400),
        capture_timeout_s=_int(
            limits.get("capture_timeout_s", 120), "limits.capture_timeout_s", 1, 86400
        ),
    )


def parse_scenario(data: Mapping[str, Any], source: str | None = None) -> Scenario:
    """校验并构造 Scenario；任何非法配置抛 ValueError。"""
    root = _mapping(data, "scenario")
    meta = _parse_meta(root, source)
    segments = _parse_segments(root)
    guest = _parse_guest(root)
    firmware_segments = [segment for segment in segments if segment.attach == "firmware"]
    guest_network = ipaddress.ip_network(f"{guest.ip}/{guest.prefix}", strict=False)
    if not any(
        guest_network.subnet_of(ipaddress.ip_network(segment.cidr))
        for segment in firmware_segments
    ):
        raise ValueError("guest.ip/prefix 必须落在 attach=firmware 的网段内")
    sink_ip = ipaddress.ip_address(guest.sink_ip)
    if not any(sink_ip in ipaddress.ip_network(segment.cidr) for segment in firmware_segments):
        raise ValueError("guest.sink_ip 必须落在 attach=firmware 的网段内")
    for label, value in (
        ("deny_sink_ip", guest.deny_sink_ip),
        ("unknown_sink_ip", guest.unknown_sink_ip),
    ):
        if value is None:
            continue
        if not any(
            ipaddress.ip_address(value) in ipaddress.ip_network(segment.cidr)
            for segment in firmware_segments
        ):
            raise ValueError(f"guest.{label} 必须落在 attach=firmware 的网段内")
    services = _parse_services(root)
    for service in services:
        listen = ipaddress.ip_address(service.listen)
        owners = [
            segment
            for segment in segments
            if listen in ipaddress.ip_network(segment.cidr)
        ]
        if not owners:
            raise ValueError(f"services.{service.name}.listen 不在任何网段内: {service.listen}")
        owner = owners[0]
        network = ipaddress.ip_network(owner.cidr)
        if listen in {network.network_address, network.broadcast_address}:
            raise ValueError(
                f"services.{service.name}.listen 不能是网络或广播地址: {service.listen}"
            )
        if service.listen == owner.gateway:
            raise ValueError(
                f"services.{service.name}.listen 不能占用网段网关: {service.listen}"
            )
    segment_ids = {segment.id for segment in segments}
    ingress_default, ingress_rules = _parse_ingress(root, segment_ids)
    egress_default, egress_allow, egress_deny = _parse_egress(root)
    codes, weights = _baseline()
    compliance = _parse_compliance(root, codes)
    risk = _parse_risk(root, codes, weights)
    capture = _parse_capture(root)
    limits = _parse_limits(root)
    return Scenario(
        meta=meta,
        guest=guest,
        segments=segments,
        services=services,
        ingress_default=ingress_default,
        ingress_rules=ingress_rules,
        egress_default=egress_default,
        egress_allow=egress_allow,
        egress_deny=egress_deny,
        compliance=compliance,
        risk=risk,
        capture=capture,
        limits=limits,
    )


def load_scenario(path: str | Path) -> Scenario:
    file_path = Path(path)
    return parse_scenario(load_yaml(file_path), source=file_path.stem)


def load_scenarios(directory: str | Path = SCENARIO_DIR) -> dict[str, Scenario]:
    base = Path(directory)
    return {path.stem: load_scenario(path) for path in sorted(base.glob("*.yaml"))}


def validate_scenario(data: Mapping[str, Any], source: str | None = None) -> None:
    parse_scenario(data, source=source)
