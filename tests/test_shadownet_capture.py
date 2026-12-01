from __future__ import annotations

import json
import socket
import struct

from src.shadownet.capture import (
    flows_from_pcap,
    main,
    parse_dns,
    parse_http_request,
    parse_tls_sni,
    summarize,
    write_flows,
)

CLIENT = "192.168.0.1"
SINK = "192.168.0.250"


def _eth(payload: bytes) -> bytes:
    return b"\xaa" * 6 + b"\xbb" * 6 + struct.pack("!H", 0x0800) + payload


def _ip(src: str, dst: str, proto: int, payload: bytes) -> bytes:
    header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        20 + len(payload),
        0,
        0,
        64,
        proto,
        0,
        socket.inet_aton(src),
        socket.inet_aton(dst),
    )
    return header + payload


def _tcp(sport: int, dport: int, flags: int = 0x02, payload: bytes = b"") -> bytes:
    return struct.pack("!HHIIBBHHH", sport, dport, 1, 0, 0x50, flags, 8192, 0, 0) + payload


def _udp(sport: int, dport: int, payload: bytes) -> bytes:
    return struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload


def _pcap(*frames: bytes) -> bytes:
    out = b"\xd4\xc3\xb2\xa1" + struct.pack("<HHIIII", 2, 4, 0, 0, 65535, 1)
    for index, frame in enumerate(frames):
        out += struct.pack("<IIII", 1_700_000_000 + index, 0, len(frame), len(frame)) + frame
    return out


def _dns_payload(name: str, *, response: bool, answer: str | None = None) -> bytes:
    qname = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00"
    flags = 0x8180 if response else 0x0100
    ancount = 1 if answer else 0
    payload = struct.pack("!HHHHHH", 0x1234, flags, 1, ancount, 0, 0) + qname
    payload += struct.pack("!HH", 1, 1)
    if answer:
        payload += b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton(answer)
    return payload


def _client_hello(sni: str) -> bytes:
    name = sni.encode()
    entry = b"\x00" + struct.pack("!H", len(name)) + name
    server_names = struct.pack("!H", len(entry)) + entry
    extension = struct.pack("!HH", 0, len(server_names)) + server_names
    extensions = struct.pack("!H", len(extension)) + extension
    body = (
        b"\x03\x03"
        + b"\x00" * 32
        + b"\x00"
        + struct.pack("!H", 2)
        + b"\x2f\x01"
        + b"\x01\x00"
        + extensions
    )
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake


def test_dns_query_and_response_attach_domain(tmp_path):
    query = _eth(_ip(CLIENT, "192.168.0.2", 17, _udp(40001, 53, _dns_payload("api.vendor.example", response=False))))
    reply = _eth(
        _ip(
            "192.168.0.2",
            CLIENT,
            17,
            _udp(53, 40001, _dns_payload("api.vendor.example", response=True, answer=SINK)),
        )
    )
    pcap = tmp_path / "dns.pcap"
    pcap.write_bytes(_pcap(query, reply))
    flows, stats = flows_from_pcap(pcap)
    assert stats["packets"] == 2
    assert stats["with_domain"] == 2
    assert flows[0].domain == "api.vendor.example"
    assert flows[1].dns_answer == SINK


def test_tls_sni_attached_to_tcp_flow(tmp_path):
    syn = _eth(_ip(CLIENT, SINK, 6, _tcp(40002, 443, 0x02)))
    hello = _eth(_ip(CLIENT, SINK, 6, _tcp(40002, 443, 0x18, _client_hello("api.vendor.example"))))
    pcap = tmp_path / "tls.pcap"
    pcap.write_bytes(_pcap(syn, hello))
    flows, stats = flows_from_pcap(pcap)
    assert len(flows) == 1
    assert flows[0].tls_sni == "api.vendor.example"
    assert flows[0].first_frame == 1
    assert flows[0].last_frame == 2
    assert stats["with_sni"] == 1


def test_http_host_attached(tmp_path):
    request = b"GET /probe HTTP/1.1\r\nHost: api.vendor.example\r\n\r\n"
    frame = _eth(_ip(CLIENT, SINK, 6, _tcp(40003, 80, 0x18, request)))
    pcap = tmp_path / "http.pcap"
    pcap.write_bytes(_pcap(frame))
    flows, _stats = flows_from_pcap(pcap)
    assert flows[0].http_method == "GET"
    assert flows[0].http_host == "api.vendor.example"


def test_flow_aggregation_and_response_seen(tmp_path):
    out = _eth(_ip(CLIENT, SINK, 6, _tcp(40004, 80, 0x18, b"GET / HTTP/1.1\r\n\r\n")))
    back = _eth(_ip(SINK, CLIENT, 6, _tcp(80, 40004, 0x18, b"HTTP/1.1 200 OK\r\n\r\n")))
    pcap = tmp_path / "agg.pcap"
    pcap.write_bytes(_pcap(out, back, out))
    flows, _stats = flows_from_pcap(pcap)
    assert len(flows) == 2
    assert flows[0].packets == 2
    assert flows[0].frames == [1, 3]
    assert flows[0].response_seen is True
    assert flows[1].response_seen is True

    one_way = tmp_path / "oneway.pcap"
    one_way.write_bytes(_pcap(out))
    single, _ = flows_from_pcap(one_way)
    assert single[0].response_seen is False


def test_truncated_record_keeps_previous_packets(tmp_path):
    good = _eth(_ip(CLIENT, SINK, 6, _tcp(40005, 80, 0x02)))
    data = _pcap(good)
    truncated = data + struct.pack("<IIII", 1_700_000_100, 0, 900, 900) + b"\x00" * 10
    pcap = tmp_path / "trunc.pcap"
    pcap.write_bytes(truncated)
    flows, stats = flows_from_pcap(pcap)
    assert len(flows) == 1
    assert any("截断" in warning for warning in stats["warnings"])


def test_non_ip_frame_is_skipped(tmp_path):
    """ARP 是抓包过滤器的正常产物，不算坏包，不该刷警告。"""
    other = b"\xaa" * 6 + b"\xbb" * 6 + struct.pack("!H", 0x0806) + b"\x00" * 28
    pcap = tmp_path / "arp.pcap"
    pcap.write_bytes(_pcap(other))
    flows, stats = flows_from_pcap(pcap)
    assert flows == []
    assert stats["warnings"] == []


def test_malformed_ipv4_frame_warns(tmp_path):
    broken = b"\xaa" * 6 + b"\xbb" * 6 + struct.pack("!H", 0x0800) + b"\x45" + b"\x00" * 5
    pcap = tmp_path / "broken.pcap"
    pcap.write_bytes(_pcap(broken))
    flows, stats = flows_from_pcap(pcap)
    assert flows == []
    assert any("无法解析" in warning for warning in stats["warnings"])


def test_summarize_counts_by_port_and_domain(tmp_path):
    tls = _eth(_ip(CLIENT, SINK, 6, _tcp(40006, 443, 0x18, _client_hello("api.vendor.example"))))
    dns = _eth(_ip(CLIENT, "192.168.0.2", 17, _udp(40007, 53, _dns_payload("api.vendor.example", response=False))))
    pcap = tmp_path / "sum.pcap"
    pcap.write_bytes(_pcap(tls, dns))
    flows, _stats = flows_from_pcap(pcap)
    summary = summarize(flows)
    assert summary["flows"] == 2
    assert summary["by_proto"]["tcp"] == 1
    assert summary["by_dport"]["443"] == 1
    assert summary["by_domain"]["api.vendor.example"] == 2


def test_write_flows_is_jsonl(tmp_path):
    frame = _eth(_ip(CLIENT, SINK, 6, _tcp(40008, 443, 0x18, _client_hello("x.example"))))
    pcap = tmp_path / "w.pcap"
    pcap.write_bytes(_pcap(frame))
    flows, _stats = flows_from_pcap(pcap)
    target = write_flows(flows, tmp_path / "flows.jsonl")
    lines = target.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 1
    payload = json.loads(lines[0])
    assert payload["flow_id"] == 1
    assert payload["tls_sni"] == "x.example"


def test_cli_writes_flows_and_reports_stats(tmp_path, capsys):
    frame = _eth(_ip(CLIENT, SINK, 6, _tcp(40009, 80, 0x18, b"GET / HTTP/1.1\r\n\r\n")))
    pcap = tmp_path / "cli.pcap"
    pcap.write_bytes(_pcap(frame))
    code = main([str(pcap), "--out", str(tmp_path / "out.jsonl"), "--summary"])
    assert code == 0
    assert (tmp_path / "out.jsonl").exists()
    payload = json.loads(capsys.readouterr().out.strip().splitlines()[0])
    assert payload["ok"] is True
    assert payload["flows"] == 1


def test_cli_missing_pcap_returns_2(tmp_path):
    assert main([str(tmp_path / "nope.pcap")]) == 2


def test_parsers_tolerate_garbage():
    assert parse_dns(b"\x00" * 4) == {}
    assert parse_tls_sni(b"\x17\x03\x03\x00\x00") is None
    assert parse_http_request(b"\x16\x03\x01junk") is None


def _pcap_at(*items) -> bytes:
    """items: (ts, frame_bytes)"""
    out = b"\xd4\xc3\xb2\xa1" + struct.pack("<HHIIII", 2, 4, 0, 0, 65535, 1)
    for ts, frame in items:
        out += struct.pack("<IIII", int(ts), 0, len(frame), len(frame)) + frame
    return out


def _dns_response_frame(port: int, name: str, answer: str) -> bytes:
    payload = _dns_payload(name, response=True, answer=answer)
    return _eth(_ip("192.168.0.2", CLIENT, 17, _udp(53, port, payload)))


def test_dns_correlation_attributes_flow_without_sni(tmp_path):
    """设备不带 SNI 直连 IP 时，用“刚解析过这个 IP”的 DNS 应答归因。"""
    dns = _dns_response_frame(40001, "signal.auto.example", SINK)
    # 真实 DCS 就是这样：ClientHello 不带 SNI 扩展
    hello = _eth(_ip(CLIENT, SINK, 6, _tcp(40002, 443, 0x18, b"\x16\x03\x01\x00\x05\x01\x00\x00\x01\x00")))
    path = tmp_path / "corr.pcap"
    path.write_bytes(_pcap_at((1000.0, dns), (1001.0, hello)))
    flows, stats = flows_from_pcap(path)
    tcp_flow = next(flow for flow in flows if flow.proto == "tcp")
    assert tcp_flow.tls_sni is None
    assert tcp_flow.domain == "signal.auto.example"
    assert tcp_flow.domain_source == "dns-correlation"
    assert stats["with_dns_correlation"] == 1


def test_dns_correlation_expires_after_window(tmp_path):
    dns = _dns_response_frame(40003, "late.example", SINK)
    later = _eth(_ip(CLIENT, SINK, 6, _tcp(40004, 443, 0x18, b"\x17\x03\x03\x00\x00")))
    path = tmp_path / "expired.pcap"
    path.write_bytes(_pcap_at((1000.0, dns), (1020.0, later)))
    flows, stats = flows_from_pcap(path)
    tcp_flow = next(flow for flow in flows if flow.proto == "tcp")
    assert tcp_flow.domain is None
    assert stats["with_dns_correlation"] == 0


def _pcap_at(*items) -> bytes:
    """items: (ts, frame_bytes)"""
    out = b"\xd4\xc3\xb2\xa1" + struct.pack("<HHIIII", 2, 4, 0, 0, 65535, 1)
    for ts, frame in items:
        out += struct.pack("<IIII", int(ts), 0, len(frame), len(frame)) + frame
    return out


def _dns_response_frame(port: int, name: str, answer: str) -> bytes:
    payload = _dns_payload(name, response=True, answer=answer)
    return _eth(_ip("192.168.0.2", CLIENT, 17, _udp(53, port, payload)))


def test_dns_correlation_attributes_flow_without_sni(tmp_path):
    """设备不带 SNI 直连 IP 时，用“刚解析过这个 IP”的 DNS 应答归因。"""
    dns = _dns_response_frame(40001, "signal.auto.example", SINK)
    # 真实 DCS 就是这样：ClientHello 不带 SNI 扩展
    hello = _eth(_ip(CLIENT, SINK, 6, _tcp(40002, 443, 0x18, b"\x16\x03\x01\x00\x05\x01\x00\x00\x01\x00")))
    path = tmp_path / "corr.pcap"
    path.write_bytes(_pcap_at((1000.0, dns), (1001.0, hello)))
    flows, stats = flows_from_pcap(path)
    tcp_flow = next(flow for flow in flows if flow.proto == "tcp")
    assert tcp_flow.tls_sni is None
    assert tcp_flow.domain == "signal.auto.example"
    assert tcp_flow.domain_source == "dns-correlation"
    assert stats["with_dns_correlation"] == 1


def test_dns_correlation_expires_after_window(tmp_path):
    dns = _dns_response_frame(40003, "late.example", SINK)
    later = _eth(_ip(CLIENT, SINK, 6, _tcp(40004, 443, 0x18, b"\x17\x03\x03\x00\x00")))
    path = tmp_path / "expired.pcap"
    path.write_bytes(_pcap_at((1000.0, dns), (1020.0, later)))
    flows, stats = flows_from_pcap(path)
    tcp_flow = next(flow for flow in flows if flow.proto == "tcp")
    assert tcp_flow.domain is None
    assert stats["with_dns_correlation"] == 0
