from __future__ import annotations

import json
import shutil
import socket
import ssl
import struct
import threading

import pytest

from src.shadownet.services import (
    NTP_EPOCH_OFFSET,
    JsonlLog,
    build_dhcpv4_request,
    build_dhcpv6_reply,
    build_dhcpv6_request,
    build_dns_query,
    build_router_advertisement,
    dhcpv4_reply,
    dhcpv4_server_loop,
    dhcpv6_server_loop,
    dns_fault_reply,
    dns_fault_server_loop,
    generate_cert,
    ntp_fault_response,
    ntp_fault_server_loop,
    ntp_reply,
    parse_dns_answer,
    parse_dns_fault_rule,
    parse_dhcpv4_packet,
    parse_dhcpv6_packet,
    parse_router_advertisement,
    probe_dhcpv4,
    probe_dhcpv6,
    probe_dns_fault,
    probe_mqtt,
    probe_ntp_fault,
    probe_onvif,
    probe_rtsp,
    probe_service_fault,
    serve_dns_fault,
    serve_dhcpv4,
    serve_dhcpv6,
    serve_http,
    serve_https,
    serve_mqtt,
    serve_ntp,
    serve_onvif,
    serve_rtsp,
    serve_service_fault,
    wait_listen,
)

HAS_OPENSSL = shutil.which("openssl") is not None


def _start(server):
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05})
    thread.daemon = True
    thread.start()
    return thread


def _get(host: str, port: int, path: str = "/", sni: str | None = None) -> bytes:
    raw = socket.create_connection(("127.0.0.1", port), timeout=5)
    if sni:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        raw = context.wrap_socket(raw, server_hostname=sni)
    raw.sendall(
        f"GET {path} HTTP/1.1\r\nHost: {sni or host}\r\nConnection: close\r\n\r\n".encode()
    )
    chunks = []
    while True:
        data = raw.recv(4096)
        if not data:
            break
        chunks.append(data)
    raw.close()
    return b"".join(chunks)


def test_dhcpv4_offer_and_lease_options_roundtrip():
    request = build_dhcpv4_request()
    reply = dhcpv4_reply(
        request,
        server_ip="192.168.0.2",
        offered_ip="192.168.0.1",
        router="192.168.0.2",
        dns="192.168.0.2",
        lease_s=45,
    )
    parsed = parse_dhcpv4_packet(reply)
    assert parsed["op"] == 2
    assert parsed["message_type"] == 2
    assert parsed["yiaddr"] == "192.168.0.1"
    assert parsed["lease_s"] == 45
    assert parsed["dns"] == ["192.168.0.2"]


def test_dhcpv4_udp_server_supports_dns_omission(tmp_path):
    log = tmp_path / "dhcpv4.log"
    sock = serve_dhcpv4("127.0.0.1", 0, log)
    stop = threading.Event()
    thread = threading.Thread(
        target=dhcpv4_server_loop,
        args=(sock,),
        kwargs={
            "server_ip": "192.168.0.2",
            "offered_ip": "192.168.0.1",
            "router": "192.168.0.2",
            "dns": None,
            "log_path": log,
            "stop": stop,
        },
        daemon=True,
    )
    thread.start()
    try:
        observed = probe_dhcpv4(
            "127.0.0.1",
            sock.getsockname()[1],
            timeout=2,
        )
    finally:
        stop.set()
        sock.close()
        thread.join(timeout=2)
    assert observed["ok"] is True
    assert observed["dns"] == []
    assert json.loads(log.read_text(encoding="utf-8").splitlines()[-1])[
        "event"
    ] == "dhcpv4"


def test_dhcpv6_advertise_and_dns_option():
    request = build_dhcpv6_request()
    reply = build_dhcpv6_reply(
        request,
        server_ip="fe80::2",
        prefix="fd00:1::/64",
        dns="fd00:1::53",
    )
    parsed = parse_dhcpv6_packet(reply)
    assert parsed["message_type"] == 2
    assert parsed["transaction_id"] == request[1:4]
    assert 23 in parsed["options"]


def test_dhcpv6_udp_server_on_ipv6_loopback(tmp_path):
    log = tmp_path / "dhcpv6.log"
    try:
        sock = serve_dhcpv6("::1", 0, log)
    except OSError as exc:
        pytest.skip(f"IPv6 loopback 不可用: {exc}")
    stop = threading.Event()
    thread = threading.Thread(
        target=dhcpv6_server_loop,
        args=(sock,),
        kwargs={
            "server_ip": "fe80::2",
            "prefix": "fd00:1::/64",
            "dns": "fd00:1::53",
            "log_path": log,
            "stop": stop,
        },
        daemon=True,
    )
    thread.start()
    try:
        observed = probe_dhcpv6(
            "::1",
            sock.getsockname()[1],
            timeout=2,
        )
    finally:
        stop.set()
        sock.close()
        thread.join(timeout=2)
    assert observed["ok"] is True
    assert observed["dns_present"] is True


def test_router_advertisement_prefix_and_rdnss_roundtrip():
    packet = build_router_advertisement(
        src="fe80::2",
        prefix="fd00:1::/64",
        dns="fd00:1::53",
    )
    parsed = parse_router_advertisement(packet)
    assert parsed["router_lifetime_s"] == 1800
    assert parsed["prefixes"][0]["prefix"] == "fd00:1::/64"
    assert parsed["dns"] == ["fd00:1::53"]
    assert parse_router_advertisement(
        build_router_advertisement(
            src="fe80::2",
            prefix="fd00:2::/64",
        )
    )["dns"] == []


def test_http_service_returns_200_and_logs(tmp_path):
    log = tmp_path / "http.log"
    server = serve_http("127.0.0.1", 0, log)
    _start(server)
    try:
        response = _get("api.vendor.example", server.server_address[1], "/probe")
    finally:
        server.shutdown()
        server.server_close()
    assert response.startswith(b"HTTP/1.1 200")
    assert b"api.vendor.example" in response
    record = json.loads(log.read_text(encoding="utf-8").strip().splitlines()[-1])
    assert record["event"] == "request"
    assert record["path"] == "/probe"
    assert record["host"] == "api.vendor.example"
    assert record["status"] == 200


@pytest.mark.skipif(not HAS_OPENSSL, reason="需要 openssl")
def test_https_service_logs_sni(tmp_path):
    cert, key = generate_cert(tmp_path / "certs", ["api.vendor.example"])
    log = tmp_path / "https.log"
    server = serve_https("127.0.0.1", 0, cert, key, log)
    _start(server)
    try:
        response = _get("127.0.0.1", server.server_address[1], "/", sni="api.vendor.example")
    finally:
        server.shutdown()
        server.server_close()
    assert response.startswith(b"HTTP/1.1 200")
    events = [
        json.loads(line)["event"] for line in log.read_text(encoding="utf-8").splitlines()
    ]
    assert "sni" in events


def test_wait_listen_returns_once_port_is_listening():
    server = serve_http("127.0.0.1", 0, None)
    _start(server)
    try:
        port = server.server_address[1]
        assert wait_listen([("127.0.0.1", port)], timeout=5.0) == []
    finally:
        server.shutdown()
        server.server_close()


def test_wait_listen_reports_pending_port_after_timeout():
    held = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    held.bind(("127.0.0.1", 0))
    port = held.getsockname()[1]
    try:
        assert wait_listen([("127.0.0.1", port)], timeout=0.3, interval=0.05) == [
            ("127.0.0.1", port)
        ]
    finally:
        held.close()


def test_ntp_reply_is_valid_server_response():
    request = bytearray(48)
    request[0] = 0x23
    request[40:48] = struct.pack("!II", 3_900_000_000, 0x80000000)
    reply = ntp_reply(bytes(request), receive_time=1_700_000_000.5)
    assert len(reply) == 48
    assert reply[0] & 0x07 == 4
    assert reply[0] & 0x38 == request[0] & 0x38
    assert reply[1] == 1
    assert reply[12:16] == b"SHAD"
    assert reply[24:32] == bytes(request[40:48])
    seconds = struct.unpack("!I", reply[40:44])[0]
    assert seconds == 1_700_000_000 + NTP_EPOCH_OFFSET


def test_ntp_reply_rejects_short_request():
    with pytest.raises(ValueError):
        ntp_reply(b"\x23" * 20)


@pytest.mark.skipif(not HAS_OPENSSL, reason="需要 openssl")
def test_cert_generation_is_loadable(tmp_path):
    cert, key = generate_cert(tmp_path / "certs", ["a.example", "b.example"])
    assert cert.exists() and key.exists()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(cert), str(key))


def test_dns_query_and_answer_roundtrip():
    query = build_dns_query("api.vendor.example")
    assert query[12] == 3 and query[13:16] == b"api"
    assert query.endswith(b"\x00" + struct.pack("!HH", 1, 1))
    response = (
        struct.pack("!HHHHHH", 0x5348, 0x8180, 1, 1, 0, 0)
        + query[12:]
        + struct.pack("!H", 0xC00C)
        + struct.pack("!HHIH", 1, 1, 60, 4)
        + socket.inet_aton("192.168.0.250")
    )
    parsed = parse_dns_answer(response)
    assert parsed["rcode"] == 0
    assert parsed["answers"] == 1
    assert parsed["address"] == "192.168.0.250"


def test_dns_fault_rules_support_nxdomain_wrong_a_and_rebind():
    rules = {
        rule.name: rule
        for rule in (
            parse_dns_fault_rule("nxdomain.example=nxdomain"),
            parse_dns_fault_rule("wrong.example=wrong_a:203.0.113.250"),
            parse_dns_fault_rule(
                "rebind.example=rebind:192.168.0.250,203.0.113.250"
            ),
        )
    }
    counters: dict[str, int] = {}

    nxdomain = dns_fault_reply(
        build_dns_query("nxdomain.example"), rules, counters
    )
    wrong = dns_fault_reply(
        build_dns_query("wrong.example"), rules, counters
    )
    first = dns_fault_reply(
        build_dns_query("rebind.example"), rules, counters
    )
    second = dns_fault_reply(
        build_dns_query("rebind.example"), rules, counters
    )

    assert nxdomain is not None
    assert parse_dns_answer(nxdomain)["rcode"] == 3
    assert parse_dns_answer(wrong)["address"] == "203.0.113.250"
    assert parse_dns_answer(first)["address"] == "192.168.0.250"
    assert parse_dns_answer(second)["address"] == "203.0.113.250"


def test_dns_fault_drop_returns_no_response():
    rule = parse_dns_fault_rule("drop.example=drop")
    assert (
        dns_fault_reply(
            build_dns_query("drop.example"),
            {rule.name: rule},
        )
        is None
    )


def test_ntp_fault_offset_and_timeout():
    request = bytearray(48)
    request[0] = 0x23
    request[40:48] = struct.pack("!II", 3_900_000_000, 0x80000000)

    shifted = ntp_fault_response(
        bytes(request),
        mode="offset",
        offset_s=31_536_000,
        receive_time=1_700_000_000,
    )
    assert shifted is not None
    assert struct.unpack("!I", shifted[40:44])[0] == (
        1_700_000_000 + 31_536_000 + NTP_EPOCH_OFFSET
    )
    assert (
        ntp_fault_response(
            bytes(request),
            mode="timeout",
            receive_time=1_700_000_000,
        )
        is None
    )


def test_ntp_fault_offset_can_be_anchored_to_request_clock():
    request = bytearray(48)
    request[0] = 0x23
    request_seconds = 3_750_000_000
    request[40:48] = struct.pack("!II", request_seconds, 0x40000000)

    shifted = ntp_fault_response(
        bytes(request),
        mode="offset",
        offset_s=120,
        receive_time=1_700_000_000,
        offset_from_request=True,
    )

    assert shifted is not None
    assert struct.unpack("!I", shifted[40:44])[0] == request_seconds + 120
    assert shifted[24:32] == bytes(request[40:48])


def test_fault_checks_observe_dns_and_ntp_behavior():
    dns_stop = threading.Event()
    rules = {
        "wrong.example": parse_dns_fault_rule(
            "wrong.example=wrong_a:203.0.113.250"
        )
    }
    dns_sock = serve_dns_fault("127.0.0.1", 0, rules)
    dns_thread = threading.Thread(
        target=dns_fault_server_loop,
        args=(dns_sock, rules, None, dns_stop),
        daemon=True,
    )
    dns_thread.start()
    try:
        result = probe_dns_fault(
            "127.0.0.1",
            "wrong.example",
            "dns-wrong-a",
            port=dns_sock.getsockname()[1],
            address="203.0.113.250",
            timeout=2,
        )
    finally:
        dns_stop.set()
        dns_sock.close()
        dns_thread.join(timeout=2)
    assert result["ok"] is True

    ntp_stop = threading.Event()
    ntp_sock = serve_ntp("127.0.0.1", 0)
    ntp_thread = threading.Thread(
        target=ntp_fault_server_loop,
        args=(ntp_sock, JsonlLog(None), ntp_stop),
        kwargs={"mode": "offset", "offset_s": 3600},
        daemon=True,
    )
    ntp_thread.start()
    try:
        result = probe_ntp_fault(
            "127.0.0.1",
            "ntp-offset",
            port=ntp_sock.getsockname()[1],
            offset_s=3600,
            timeout=2,
        )
    finally:
        ntp_stop.set()
        ntp_sock.close()
        ntp_thread.join(timeout=2)
    assert result["ok"] is True
    assert abs(result["observed_offset_s"] - 3600) < 1


def test_service_status_and_malformed_checks_observe_actual_response():
    status_server = serve_http("127.0.0.1", 0, status=503)
    status_thread = _start(status_server)
    try:
        status = probe_service_fault(
            "127.0.0.1",
            status_server.server_address[1],
            "http-status",
            host="update.example",
            status=503,
            timeout=2,
        )
    finally:
        status_server.shutdown()
        status_server.server_close()
        status_thread.join(timeout=2)
    assert status["ok"] is True

    malformed_server = serve_service_fault("127.0.0.1", 0, "malformed")
    malformed_thread = threading.Thread(
        target=malformed_server.serve_forever,
        kwargs={"poll_interval": 0.05},
        daemon=True,
    )
    malformed_thread.start()
    try:
        malformed = probe_service_fault(
            "127.0.0.1",
            malformed_server.server_address[1],
            "http-malformed",
            host="update.example",
            timeout=2,
        )
    finally:
        malformed_server.shutdown()
        malformed_server.server_close()
        malformed_thread.join(timeout=2)
    assert malformed["ok"] is True


def test_tls_reset_and_unreachable_checks():
    reset_server = serve_service_fault("127.0.0.1", 0, "reset")
    reset_thread = threading.Thread(
        target=reset_server.serve_forever,
        kwargs={"poll_interval": 0.05},
        daemon=True,
    )
    reset_thread.start()
    try:
        reset = probe_service_fault(
            "127.0.0.1",
            reset_server.server_address[1],
            "tls-reset",
            host="update.example",
            timeout=2,
        )
    finally:
        reset_server.shutdown()
        reset_server.server_close()
        reset_thread.join(timeout=2)
    assert reset["ok"] is True

    held = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    held.bind(("127.0.0.1", 0))
    port = held.getsockname()[1]
    held.close()
    unreachable = probe_service_fault(
        "127.0.0.1",
        port,
        "https-unreachable",
        host="update.example",
        timeout=1,
    )
    assert unreachable["ok"] is True


def test_rtsp_onvif_and_mqtt_services_are_probeable(tmp_path):
    cases = (
        ("rtsp", serve_rtsp("127.0.0.1", 0, tmp_path / "rtsp.log"), probe_rtsp),
        ("onvif", serve_onvif("127.0.0.1", 0, tmp_path / "onvif.log"), probe_onvif),
        ("mqtt", serve_mqtt("127.0.0.1", 0, tmp_path / "mqtt.log"), probe_mqtt),
    )
    for _name, server, probe in cases:
        thread = _start(server)
        try:
            observed = probe(
                "127.0.0.1",
                server.server_address[1],
                timeout=2,
            )
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)
        assert observed["ok"] is True

    rtsp = json.loads(
        (tmp_path / "rtsp.log").read_text(encoding="utf-8").splitlines()[-1]
    )
    onvif = json.loads(
        (tmp_path / "onvif.log").read_text(encoding="utf-8").splitlines()[-1]
    )
    mqtt = [
        json.loads(line)
        for line in (tmp_path / "mqtt.log").read_text(encoding="utf-8").splitlines()
    ]
    assert rtsp["method"] == "OPTIONS"
    assert onvif["path"] == "/onvif/device_service"
    assert {item["packet"] for item in mqtt} >= {
        "CONNECT",
        "PUBLISH",
        "PINGREQ",
        "DISCONNECT",
    }


def test_rtsp_and_mqtt_probes_reject_invalid_targets():
    held = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    held.bind(("127.0.0.1", 0))
    port = held.getsockname()[1]
    held.close()
    with pytest.raises(OSError):
        probe_rtsp("127.0.0.1", port, timeout=0.2)
    with pytest.raises(OSError):
        probe_onvif("127.0.0.1", port, timeout=0.2)
    with pytest.raises(OSError):
        probe_mqtt("127.0.0.1", port, timeout=0.2)
    with pytest.raises(ValueError):
        probe_mqtt("127.0.0.1", 1883, topic="")


@pytest.mark.skipif(not HAS_OPENSSL, reason="需要 openssl")
def test_tls_certificate_mismatch_is_detected_with_controlled_ca(tmp_path):
    cert, key = generate_cert(tmp_path / "wrong", ["wrong-host.invalid"])
    server = serve_https("127.0.0.1", 0, cert, key)
    thread = _start(server)
    try:
        result = probe_service_fault(
            "127.0.0.1",
            server.server_address[1],
            "tls-cert-invalid",
            host="update.example",
            cert=cert,
            timeout=2,
        )
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
    assert result["ok"] is True


@pytest.mark.skipif(not HAS_OPENSSL, reason="需要 openssl")
def test_https_logs_non_http_application_bytes(tmp_path):
    cert, key = generate_cert(tmp_path / "certs", ["signal.auto.mydlink.com"])
    log_path = tmp_path / "service.log"
    server = serve_https("127.0.0.1", 0, cert, key, log_path)
    thread = _start(server)
    raw = b"\x00\x01shadownet-private-protocol\r\n"
    try:
        sock = socket.create_connection(
            ("127.0.0.1", server.server_address[1]), timeout=2
        )
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        with context.wrap_socket(
            sock, server_hostname="signal.auto.mydlink.com"
        ) as tls:
            tls.sendall(raw)
            tls.recv(4096)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)

    rows = [
        json.loads(line)
        for line in log_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    invalid = [
        item for item in rows if item.get("event") == "invalid-http-request"
    ]
    assert invalid
    assert invalid[0]["raw_hex"] == raw.hex()
    assert "shadownet-private-protocol" in invalid[0]["raw_text"]
