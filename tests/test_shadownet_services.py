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
    build_dns_query,
    generate_cert,
    ntp_reply,
    parse_dns_answer,
    serve_http,
    serve_https,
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
