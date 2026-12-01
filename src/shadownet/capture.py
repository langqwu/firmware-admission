"""PCAP → flows（SN-5）。

纯标准库解析 libpcap（Ethernet + IPv4 + TCP/UDP），不依赖 tshark /  scapy：
Windows 与 WSL 行为一致，也不需要在客户机上装 100MB 的 wireshark 套件。

数据来源是 tcpdump 抓的 pcap，只取 L3/L4 五元组与 L7 线索（DNS 名、HTTP Host、
TLS SNI）；解析失败的单包跳过并计入 stats，不影响整体。
"""

from __future__ import annotations

import argparse
import json
import struct
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path

__all__ = [
    "Flow",
    "flows_from_pcap",
    "main",
    "parse_pcap",
    "summarize",
    "write_flows",
]

_MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", False),
    b"\xa1\xb2\xc3\xd4": (">", False),
    b"\x4d\x3c\xb2\xa1": ("<", True),
    b"\xa1\xb2\x3c\x4d": (">", True),
}

_HTTP_METHODS = (b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"OPTIONS ")


@dataclass(frozen=True)
class Packet:
    frame: int
    ts: float
    proto: str
    src: str
    sport: int
    dst: str
    dport: int
    payload: bytes = b""
    tcp_flags: str = ""


@dataclass
class Flow:
    flow_id: int
    first_frame: int
    last_frame: int
    ts_first: float
    proto: str
    src: str
    sport: int
    dst: str
    dport: int
    packets: int = 1
    bytes: int = 0
    domain: str | None = None
    dns_answer: str | None = None
    http_method: str | None = None
    http_host: str | None = None
    tls_sni: str | None = None
    tls_alert: str | None = None
    domain_source: str | None = None
    tcp_flags: str = ""
    response_seen: bool = False
    frames: list[int] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


def _u16(data: bytes, offset: int) -> int:
    return struct.unpack_from("!H", data, offset)[0]


def parse_pcap(path: str | Path) -> tuple[list[Packet], list[str]]:
    """返回 (包列表, 警告列表)。截断的尾部记录只记警告，不抛异常。"""
    raw = Path(path).read_bytes()
    warnings: list[str] = []
    if len(raw) < 24:
        raise ValueError(f"pcap 太短: {len(raw)} 字节")
    magic = raw[:4]
    if magic not in _MAGICS:
        raise ValueError(f"不支持的 pcap 文件头: {magic.hex()}")
    endian, nanosecond = _MAGICS[magic]
    linktype = struct.unpack_from(f"{endian}I", raw, 20)[0]
    if linktype != 1:
        raise ValueError(f"只支持 Ethernet(linktype=1)，收到 {linktype}")

    packets: list[Packet] = []
    offset = 24
    frame = 0
    while offset + 16 <= len(raw):
        sec, frac, incl, _orig = struct.unpack_from(f"{endian}IIII", raw, offset)
        offset += 16
        if offset + incl > len(raw):
            warnings.append(f"frame {frame + 1} 记录被截断，停止解析")
            break
        frame += 1
        data = raw[offset : offset + incl]
        offset += incl
        ts = sec + frac / (1_000_000_000 if nanosecond else 1_000_000)
        packet = _decode_frame(data, frame, ts)
        if packet is None:
            # 只对“本该解析却没解析出来”的 TCP/UDP 报警；IGMP 等无关协议静默跳过
            proto = _l4_proto(data) if _is_ipv4(data) else None
            if _is_ipv4(data) and (proto is None or proto in (6, 17)):
                warnings.append(f"frame {frame} 无法解析，跳过")
            continue
        packets.append(packet)
    return packets, warnings


def _ethertype(data: bytes) -> int | None:
    if len(data) < 14:
        return None
    ethertype = _u16(data, 12)
    if ethertype == 0x8100 and len(data) >= 18:
        ethertype = _u16(data, 16)
    return ethertype


def _is_ipv4(data: bytes) -> bool:
    return _ethertype(data) == 0x0800


def _l4_proto(data: bytes) -> int | None:
    if len(data) < 14:
        return None
    offset = 18 if _u16(data, 12) == 0x8100 else 14
    if len(data) < offset + 10:
        return None
    return data[offset + 9]


def _l4_proto(data: bytes) -> int | None:
    if len(data) < 14:
        return None
    offset = 18 if _u16(data, 12) == 0x8100 else 14
    if len(data) < offset + 10:
        return None
    return data[offset + 9]


def _decode_frame(data: bytes, frame: int, ts: float) -> Packet | None:
    try:
        return _decode_ipv4(data, frame, ts)
    except (IndexError, struct.error, ValueError):
        return None


def _decode_ipv4(data: bytes, frame: int, ts: float) -> Packet | None:
    if len(data) < 14:
        return None
    ethertype = _u16(data, 12)
    offset = 14
    if ethertype == 0x8100:  # VLAN
        if len(data) < 18:
            return None
        ethertype = _u16(data, 16)
        offset = 18
    if ethertype != 0x0800 or len(data) < offset + 20:
        return None
    ihl = (data[offset] & 0x0F) * 4
    if ihl < 20:
        return None
    protocol = data[offset + 9]
    src = ".".join(str(b) for b in data[offset + 12 : offset + 16])
    dst = ".".join(str(b) for b in data[offset + 16 : offset + 20])
    total_len = _u16(data, offset + 2)
    body = data[offset + ihl : offset + max(total_len, ihl)]
    if protocol == 6 and len(body) >= 20:
        sport, dport = _u16(body, 0), _u16(body, 2)
        doff = (body[12] >> 4) * 4
        return Packet(
            frame=frame,
            ts=ts,
            proto="tcp",
            src=src,
            sport=sport,
            dst=dst,
            dport=dport,
            payload=body[doff:],
            tcp_flags=_tcp_flags(body[13]),
        )
    if protocol == 17 and len(body) >= 8:
        return Packet(
            frame=frame,
            ts=ts,
            proto="udp",
            src=src,
            sport=_u16(body, 0),
            dst=dst,
            dport=_u16(body, 2),
            payload=body[8:],
        )
    return None


def _tcp_flags(flag_byte: int) -> str:
    names = []
    for bit, letter in ((0x02, "S"), (0x10, "A"), (0x01, "F"), (0x04, "R"), (0x08, "P")):
        if flag_byte & bit:
            names.append(letter)
    return "".join(names)


def _read_name(data: bytes, offset: int, depth: int = 0) -> tuple[str, int]:
    """读 DNS 名字，支持压缩指针；越界抛 ValueError。"""
    labels: list[str] = []
    while True:
        if offset >= len(data) or depth > 8:
            raise ValueError("DNS 名字越界")
        length = data[offset]
        if length == 0:
            return ".".join(labels), offset + 1
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(data):
                raise ValueError("DNS 指针越界")
            pointer = ((length & 0x3F) << 8) | data[offset + 1]
            target, _ = _read_name(data, pointer, depth + 1)
            if target:
                labels.append(target)
            return ".".join(labels), offset + 2
        labels.append(data[offset + 1 : offset + 1 + length].decode("ascii", "replace"))
        offset += 1 + length


def parse_dns(payload: bytes) -> dict:
    """提取第一条查询名与第一个 A 记录；不是 DNS 则返回空 dict。"""
    if len(payload) < 12:
        return {}
    _id, flags, qdcount, ancount = struct.unpack_from("!HHHH", payload, 0)
    if qdcount == 0:
        return {}
    try:
        name, offset = _read_name(payload, 12)
        offset += 4  # qtype + qclass
        result = {
            "query": name,
            "is_response": bool(flags & 0x8000),
            "rcode": flags & 0x000F,
            "answer": None,
        }
        for _ in range(ancount):
            _, offset = _read_name(payload, offset)
            rtype, _rclass, _ttl, rdlength = struct.unpack_from("!HHIH", payload, offset)
            offset += 10
            value = payload[offset : offset + rdlength]
            offset += rdlength
            if rtype == 1 and rdlength == 4 and result["answer"] is None:
                result["answer"] = ".".join(str(b) for b in value)
        return result
    except (ValueError, struct.error, UnicodeError):
        return {}


def parse_tls_sni(payload: bytes) -> str | None:
    """从 ClientHello 里取 SNI；解析失败返回 None。"""
    try:
        if len(payload) < 6 or payload[0] != 0x16:
            return None
        record_len = int.from_bytes(payload[3:5], "big")
        body = payload[5 : 5 + record_len]
        if not body or body[0] != 0x01:
            return None
        index = 4 + 2 + 32
        index += 1 + body[index]
        index += 2 + int.from_bytes(body[index : index + 2], "big")
        index += 1 + body[index]
        ext_end = index + 2 + int.from_bytes(body[index : index + 2], "big")
        index += 2
        while index + 4 <= min(ext_end, len(body)):
            etype = int.from_bytes(body[index : index + 2], "big")
            elen = int.from_bytes(body[index + 2 : index + 4], "big")
            data = body[index + 4 : index + 4 + elen]
            if etype == 0 and len(data) >= 5:
                name_len = int.from_bytes(data[3:5], "big")
                return data[5 : 5 + name_len].decode("ascii", "replace")
            index += 4 + elen
    except (IndexError, ValueError, UnicodeError):
        return None
    return None


def parse_http_request(payload: bytes) -> tuple[str, str | None] | None:
    if not payload.startswith(_HTTP_METHODS):
        return None
    head = payload.split(b"\r\n\r\n", 1)[0].decode("latin-1", "replace")
    lines = head.split("\r\n")
    parts = lines[0].split(" ")
    if len(parts) < 2:
        return None
    host = None
    for line in lines[1:]:
        if line.lower().startswith("host:"):
            host = line.split(":", 1)[1].strip()
            break
    return parts[0], host


def flows_from_pcap(pcap_path: str | Path) -> tuple[list[Flow], dict]:
    """聚合为双向可识别的 flow 列表；返回 (flows, stats)。"""
    packets, warnings = parse_pcap(pcap_path)
    flows: dict[tuple, Flow] = {}
    order: list[tuple] = []
    for packet in packets:
        key = (packet.proto, packet.src, packet.sport, packet.dst, packet.dport)
        flow = flows.get(key)
        if flow is None:
            flow = Flow(
                flow_id=0,
                first_frame=packet.frame,
                last_frame=packet.frame,
                ts_first=packet.ts,
                proto=packet.proto,
                src=packet.src,
                sport=packet.sport,
                dst=packet.dst,
                dport=packet.dport,
                packets=0,
                bytes=0,
            )
            flows[key] = flow
            order.append(key)
        flow.last_frame = packet.frame
        flow.packets += 1
        flow.frames.append(packet.frame)
        flow.bytes += len(packet.payload)
        if packet.tcp_flags:
            flow.tcp_flags = packet.tcp_flags
        _attach_l7(flow, packet)

    result: list[Flow] = []
    for index, key in enumerate(order, start=1):
        flow = flows[key]
        flow.flow_id = index
        reverse = flows.get((flow.proto, flow.dst, flow.dport, flow.src, flow.sport))
        flow.response_seen = bool(reverse is not None and reverse.bytes > 0)
        result.append(flow)

    _attribute_by_dns(result)

    stats = {
        "packets": len(packets),
        "flows": len(result),
        "warnings": warnings,
        "with_domain": sum(1 for flow in result if flow.domain),
        "with_sni": sum(1 for flow in result if flow.tls_sni),
        "with_dns_correlation": sum(
            1 for flow in result if flow.domain_source == "dns-correlation"
        ),
        "with_http": sum(1 for flow in result if flow.http_host),
    }
    return result, stats


_DNS_WINDOW_S = 3.0


def _name_of(flow: Flow) -> str | None:
    return flow.tls_sni or flow.http_host or flow.domain


def _attribute_by_dns(flows: list[Flow]) -> None:
    """没有 SNI / Host 的连接，按“刚解析过这个 IP”的 DNS 应答归因。

    很多 IoT 设备直接连 IP，ClientHello 里不带 SNI；但它在连之前一定会先解析域名。
    只在应答后 10 秒内、且取最近一次应答，避免把同 IP 上的其它连接张冠李戴。
    """
    answers = sorted(
        (flow.ts_first, flow.dns_answer, flow.domain)
        for flow in flows
        if flow.domain and flow.dns_answer and 53 in (flow.sport, flow.dport)
    )
    if not answers:
        return
    for flow in flows:
        if _name_of(flow) or 53 in (flow.sport, flow.dport):
            continue
        best: str | None = None
        for ts, address, name in answers:
            if ts > flow.ts_first + 0.5:
                break
            if address == flow.dst and flow.ts_first - ts <= _DNS_WINDOW_S:
                best = name
        if best:
            flow.domain = best
            flow.domain_source = "dns-correlation"


def _attach_l7(flow: Flow, packet: Packet) -> None:
    if not packet.payload:
        return
    if packet.proto == "udp" and 53 in (packet.sport, packet.dport):
        info = parse_dns(packet.payload)
        if info:
            flow.domain = flow.domain or info["query"]
            flow.dns_answer = flow.dns_answer or info["answer"]
        return
    if packet.proto != "tcp":
        return
    sni = parse_tls_sni(packet.payload)
    if sni:
        flow.tls_sni = flow.tls_sni or sni
        return
    request = parse_http_request(packet.payload)
    if request:
        flow.http_method = flow.http_method or request[0]
        flow.http_host = flow.http_host or request[1]


def summarize(flows: list[Flow]) -> dict:
    """按 proto / dport / domain / SNI 计数，供报告直接引用。"""
    def bump(bucket: dict, key: str | None) -> None:
        if key:
            bucket[key] = bucket.get(key, 0) + 1

    by_proto: dict[str, int] = {}
    by_port: dict[str, int] = {}
    by_domain: dict[str, int] = {}
    for flow in flows:
        bump(by_proto, flow.proto)
        bump(by_port, str(flow.dport))
        bump(by_domain, flow.domain or flow.tls_sni or flow.http_host)
    return {
        "flows": len(flows),
        "by_proto": by_proto,
        "by_dport": by_port,
        "by_domain": by_domain,
        "with_response": sum(1 for flow in flows if flow.response_seen),
    }


def write_flows(flows: list[Flow], path: str | Path) -> Path:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("w", encoding="utf-8", newline="\n") as handle:
        for flow in flows:
            handle.write(json.dumps(flow.to_dict(), ensure_ascii=False) + "\n")
    return target


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="shadownet.capture", description="pcap → flows.jsonl")
    parser.add_argument("pcap")
    parser.add_argument("--out", default=None)
    parser.add_argument("--summary", action="store_true")
    args = parser.parse_args(argv)

    pcap = Path(args.pcap)
    if not pcap.is_file():
        print(json.dumps({"ok": False, "error": f"找不到 pcap: {pcap}"}, ensure_ascii=False))
        return 2
    try:
        flows, stats = flows_from_pcap(pcap)
    except ValueError as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False))
        return 1
    out = Path(args.out) if args.out else pcap.with_name("flows.jsonl")
    write_flows(flows, out)
    print(
        json.dumps(
            {"ok": bool(flows), "pcap": str(pcap), "out": str(out), "flows": len(flows), "stats": stats},
            ensure_ascii=False,
        )
    )
    if args.summary:
        print(json.dumps(summarize(flows), ensure_ascii=False))
    return 0 if flows else 1


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
