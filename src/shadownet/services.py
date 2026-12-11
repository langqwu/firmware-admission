"""影子网络的假服务与探针（SN-4）。

只用标准库：HTTP/HTTPS 应答并记 JSONL、NTP 应答、自签证书生成，
以及 DNS/NTP 探针（替代缺失的 `dig`，避免给 WSL 装额外包）。

用法（从仓库根目录执行）：
    python3 -m src.shadownet.services http  --bind 192.168.0.250 --port 80 --log <run>/http.log
    python3 -m src.shadownet.services https --bind 192.168.0.250 --port 443 \
        --cert <run>/cert.pem --key <run>/key.pem --log <run>/https.log
    python3 -m src.shadownet.services ntp   --bind 192.168.0.250 --port 123 --log <run>/ntp.log
    python3 -m src.shadownet.services cert  --out-dir <run>/certs --hosts a.example,b.example
    python3 -m src.shadownet.services dns-probe --server 192.168.0.2 --name api.vendor.example
    python3 -m src.shadownet.services ntp-probe --server 192.168.0.250 --timeout 3
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import shutil
import socket
import socketserver
import ssl
import struct
import subprocess
import sys
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

__all__ = [
    "NTP_EPOCH_OFFSET",
    "DnsFaultRule",
    "build_dns_query",
    "build_dhcpv6_reply",
    "build_router_advertisement",
    "dhcpv4_reply",
    "dns_fault_reply",
    "dns_fault_server_loop",
    "generate_cert",
    "main",
    "ntp_fault_response",
    "ntp_fault_server_loop",
    "ntp_reply",
    "parse_dns_answer",
    "parse_dhcpv4_packet",
    "parse_dhcpv6_packet",
    "parse_router_advertisement",
    "parse_dns_fault_rule",
    "probe_dns_fault",
    "probe_dhcpv4",
    "probe_dhcpv6",
    "probe_ntp_fault",
    "probe_service_fault",
    "serve_dns_fault",
    "serve_dhcpv4",
    "serve_dhcpv6",
    "serve_http",
    "serve_ntp",
    "serve_service_fault",
    "probe_dns",
    "probe_mqtt",
    "probe_onvif",
    "probe_rtsp",
    "wait_listen",
    "probe_ntp",
    "serve_mqtt",
    "serve_onvif",
    "serve_rtsp",
]

NTP_EPOCH_OFFSET = 2_208_988_800  # 1900-01-01 → 1970-01-01 的秒数
_DNS_FAULT_MODES = frozenset({"a", "nxdomain", "drop", "wrong_a", "rebind"})


@dataclass(frozen=True)
class DnsFaultRule:
    name: str
    mode: str
    address: str | None = None
    rebind_address: str | None = None

    def __post_init__(self) -> None:
        name = self.name.strip().lower().rstrip(".")
        if not name or any(not label for label in name.split(".")):
            raise ValueError(f"DNS 故障规则域名非法: {self.name!r}")
        if self.mode not in _DNS_FAULT_MODES:
            raise ValueError(f"不支持的 DNS 故障模式: {self.mode!r}")
        for field, value, required in (
            ("address", self.address, self.mode in {"a", "wrong_a"}),
            ("rebind_address", self.rebind_address, self.mode == "rebind"),
        ):
            if required and value is None:
                raise ValueError(f"DNS 故障模式 {self.mode} 缺少 {field}")
            if value is not None:
                try:
                    socket.inet_aton(value)
                except OSError:
                    raise ValueError(f"DNS 故障 {field} 不是 IPv4: {value!r}") from None
        object.__setattr__(self, "name", name)


def _now() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="milliseconds")


class JsonlLog:
    """追加写 JSONL；父目录不存在时自动创建。"""

    def __init__(self, path: str | Path | None) -> None:
        self.path = Path(path) if path else None
        if self.path is not None:
            self.path.parent.mkdir(parents=True, exist_ok=True)

    def write(self, payload: dict) -> None:
        if self.path is None:
            return
        record = {"ts": _now(), **payload}
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")


def _http_handler(
    log: JsonlLog,
    service: str,
    *,
    status: int = 200,
    retry_after_s: int | None = None,
):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "shadownet"

        def _log_invalid_request(self) -> None:
            self._shadownet_request_logged = True
            raw = getattr(self, "raw_requestline", b"")
            if not raw:
                return
            sample = raw[:2048]
            log.write(
                {
                    "event": "invalid-http-request",
                    "service": service,
                    "peer": self.client_address[0],
                    "raw_length": len(raw),
                    "raw_hex": sample.hex(),
                    "raw_text": sample.decode("latin-1"),
                }
            )

        def handle_one_request(self) -> None:
            self._shadownet_request_logged = False
            try:
                super().handle_one_request()
            except ValueError:
                self._log_invalid_request()
                raise
            finally:
                if not self._shadownet_request_logged:
                    self._log_invalid_request()

        def _respond(self) -> None:
            host = self.headers.get("Host", "")
            body = json.dumps(
                {
                    "service": service,
                    "host": host,
                    "path": self.path,
                    "status": status,
                },
                ensure_ascii=False,
            ).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            if retry_after_s is not None:
                self.send_header("Retry-After", str(retry_after_s))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)
            self._shadownet_request_logged = True
            log.write(
                {
                    "event": "request",
                    "service": service,
                    "method": self.command,
                    "path": self.path,
                    "host": host,
                    "peer": self.client_address[0],
                    "status": status,
                    "ua": self.headers.get("User-Agent", ""),
                }
            )

        do_GET = _respond
        do_POST = _respond
        do_HEAD = _respond

        def log_message(self, fmt: str, *args) -> None:  # 不写 stderr
            return

    return Handler


def serve_http(
    bind: str,
    port: int,
    log_path: str | Path | None = None,
    *,
    service: str = "shadownet",
    status: int = 200,
    retry_after_s: int | None = None,
) -> ThreadingHTTPServer:
    server = ThreadingHTTPServer(
        (bind, port),
        _http_handler(
            JsonlLog(log_path),
            service,
            status=status,
            retry_after_s=retry_after_s,
        ),
    )
    return server


def serve_https(
    bind: str,
    port: int,
    cert: str | Path,
    key: str | Path,
    log_path: str | Path | None = None,
    *,
    service: str = "shadownet",
    status: int = 200,
    retry_after_s: int | None = None,
) -> ThreadingHTTPServer:
    """起 HTTPS；SNI 写进同一个 JSONL，供 SN-5 识别设备到底访问了哪个域名。"""
    log = JsonlLog(log_path)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(cert), str(key))

    def _on_sni(_socket, name: str | None, _ctx) -> None:
        log.write({"event": "sni", "service": service, "sni": name or ""})

    context.set_servername_callback(_on_sni)
    server = ThreadingHTTPServer(
        (bind, port),
        _http_handler(
            log,
            service,
            status=status,
            retry_after_s=retry_after_s,
        ),
    )
    server.socket = context.wrap_socket(server.socket, server_side=True)
    return server


class _ThreadingTCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def _read_line(conn: socket.socket, limit: int = 8192) -> bytes:
    data = bytearray()
    while len(data) < limit:
        chunk = conn.recv(1)
        if not chunk:
            break
        data.extend(chunk)
        if data.endswith(b"\r\n"):
            break
    return bytes(data)


_RTSP_METHODS = frozenset(
    {"OPTIONS", "DESCRIBE", "SETUP", "PLAY", "PAUSE", "TEARDOWN"}
)


class _RtspHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        try:
            request_line = _read_line(self.request)
            if not request_line:
                return
            headers: dict[str, str] = {}
            while True:
                line = _read_line(self.request)
                if line in {b"", b"\r\n"}:
                    break
                key, separator, value = line.decode(
                    "latin-1", "replace"
                ).partition(":")
                if separator:
                    headers[key.strip().lower()] = value.strip()
            method, _, target = request_line.decode(
                "latin-1", "replace"
            ).strip().partition(" ")
            method = method.upper()
            status = 200 if method in _RTSP_METHODS and target else 405
            reason = "OK" if status == 200 else "Method Not Allowed"
            cseq = headers.get("cseq", "0")
            response = (
                f"RTSP/1.0 {status} {reason}\r\n"
                f"CSeq: {cseq}\r\n"
                "Content-Length: 0\r\n\r\n"
            ).encode("ascii")
            self.request.sendall(response)
            self.server.log.write(
                {
                    "event": "rtsp",
                    "method": method,
                    "target": target,
                    "peer": self.client_address[0],
                    "cseq": cseq,
                    "status": status,
                }
            )
        except OSError:
            return


def serve_rtsp(
    bind: str,
    port: int,
    log_path: str | Path | None = None,
) -> _ThreadingTCPServer:
    """最小 RTSP 控制面服务；只证明媒体控制端口可达，不传输真实视频。"""

    server = _ThreadingTCPServer((bind, port), _RtspHandler)
    server.log = JsonlLog(log_path)
    return server


def probe_rtsp(
    server: str,
    port: int,
    *,
    timeout: float = 3.0,
) -> dict:
    request = (
        f"OPTIONS rtsp://{server}:{port}/stream RTSP/1.0\r\n"
        "CSeq: 1\r\n"
        "User-Agent: shadownet-probe\r\n\r\n"
    ).encode("ascii")
    with socket.create_connection((server, port), timeout=timeout) as conn:
        conn.sendall(request)
        response = b""
        while b"\r\n\r\n" not in response and len(response) < 8192:
            chunk = conn.recv(2048)
            if not chunk:
                break
            response += chunk
    text = response.decode("latin-1", "replace")
    return {
        "ok": text.startswith("RTSP/1.0 200"),
        "status_line": text.splitlines()[0] if text else "",
        "cseq": next(
            (
                line.split(":", 1)[1].strip()
                for line in text.splitlines()
                if line.lower().startswith("cseq:")
            ),
            "",
        ),
    }


def _onvif_handler(log: JsonlLog):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "shadownet-onvif"

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0") or 0)
            body = self.rfile.read(min(length, 65536)).decode(
                "utf-8", "replace"
            )
            if self.path != "/onvif/device_service":
                self.send_error(404)
                return
            response_body = (
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" '
                'xmlns:tds="http://www.onvif.org/ver10/device/wsdl">'
                "<s:Body><tds:GetSystemDateAndTimeResponse>"
                "<tds:SystemDateAndTime><tds:UTCDateTime>"
                "<tds:Date><tds:Year>2026</tds:Year><tds:Month>12</tds:Month>"
                "<tds:Day>10</tds:Day></tds:Date>"
                "<tds:Time><tds:Hour>0</tds:Hour><tds:Minute>0</tds:Minute>"
                "<tds:Second>0</tds:Second></tds:Time>"
                "</tds:UTCDateTime></tds:SystemDateAndTime>"
                "</tds:GetSystemDateAndTimeResponse></s:Body></s:Envelope>"
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/soap+xml")
            self.send_header("Content-Length", str(len(response_body)))
            self.end_headers()
            self.wfile.write(response_body)
            log.write(
                {
                    "event": "onvif",
                    "peer": self.client_address[0],
                    "path": self.path,
                    "soap_action": self.headers.get("SOAPAction", ""),
                    "body_bytes": len(body),
                }
            )

        def log_message(self, fmt: str, *args) -> None:
            return

    return Handler


def serve_onvif(
    bind: str,
    port: int,
    log_path: str | Path | None = None,
) -> ThreadingHTTPServer:
    """最小 ONVIF Device Service，实现可控的 SOAP 响应。"""

    return ThreadingHTTPServer((bind, port), _onvif_handler(JsonlLog(log_path)))


def probe_onvif(
    server: str,
    port: int,
    *,
    timeout: float = 3.0,
) -> dict:
    body = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" '
        'xmlns:tds="http://www.onvif.org/ver10/device/wsdl">'
        "<s:Body><tds:GetSystemDateAndTime/></s:Body></s:Envelope>"
    ).encode("utf-8")
    request = (
        b"POST /onvif/device_service HTTP/1.1\r\n"
        + f"Host: {server}:{port}\r\n".encode("ascii")
        + b"Content-Type: application/soap+xml\r\n"
        + b'SOAPAction: "http://www.onvif.org/ver10/device/wsdl/GetSystemDateAndTime"\r\n'
        + f"Content-Length: {len(body)}\r\n".encode("ascii")
        + b"Connection: close\r\n\r\n"
        + body
    )
    with socket.create_connection((server, port), timeout=timeout) as conn:
        conn.sendall(request)
        chunks = []
        while True:
            chunk = conn.recv(4096)
            if not chunk:
                break
            chunks.append(chunk)
    response = b"".join(chunks).decode("utf-8", "replace")
    return {
        "ok": response.startswith("HTTP/1.0 200")
        or response.startswith("HTTP/1.1 200"),
        "status_line": response.splitlines()[0] if response else "",
        "soap_response": "GetSystemDateAndTimeResponse" in response,
    }


def _mqtt_remaining_length(
    conn: socket.socket,
) -> tuple[int, int] | None:
    multiplier = 1
    value = 0
    consumed = 0
    while consumed < 4:
        raw = conn.recv(1)
        if not raw:
            return None
        consumed += 1
        byte = raw[0]
        value += (byte & 0x7F) * multiplier
        if not byte & 0x80:
            return value, consumed
        multiplier *= 128
    raise ValueError("MQTT remaining length 超过 4 字节")


def _mqtt_field(payload: bytes, offset: int) -> tuple[bytes, int]:
    if offset + 2 > len(payload):
        raise ValueError("MQTT length field 越界")
    length = struct.unpack("!H", payload[offset : offset + 2])[0]
    start = offset + 2
    end = start + length
    if end > len(payload):
        raise ValueError("MQTT field 越界")
    return payload[start:end], end


class _MqttHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        try:
            while True:
                first = self.request.recv(1)
                if not first:
                    return
                decoded = _mqtt_remaining_length(self.request)
                if decoded is None:
                    return
                remaining, _ = decoded
                payload = b""
                while len(payload) < remaining:
                    chunk = self.request.recv(remaining - len(payload))
                    if not chunk:
                        return
                    payload += chunk
                packet_type = first[0] >> 4
                if packet_type == 1:
                    self.request.sendall(b"\x20\x02\x00\x00")
                    self.server.log.write(
                        {
                            "event": "mqtt",
                            "packet": "CONNECT",
                            "peer": self.client_address[0],
                        }
                    )
                elif packet_type == 3:
                    topic, offset = _mqtt_field(payload, 0)
                    self.server.log.write(
                        {
                            "event": "mqtt",
                            "packet": "PUBLISH",
                            "peer": self.client_address[0],
                            "topic": topic.decode("utf-8", "replace"),
                            "payload_bytes": max(0, len(payload) - offset),
                        }
                    )
                elif packet_type == 12:
                    self.request.sendall(b"\xd0\x00")
                    self.server.log.write(
                        {
                            "event": "mqtt",
                            "packet": "PINGREQ",
                            "peer": self.client_address[0],
                        }
                    )
                elif packet_type == 14:
                    self.server.log.write(
                        {
                            "event": "mqtt",
                            "packet": "DISCONNECT",
                            "peer": self.client_address[0],
                        }
                    )
                    return
        except (OSError, ValueError):
            return


def serve_mqtt(
    bind: str,
    port: int,
    log_path: str | Path | None = None,
) -> _ThreadingTCPServer:
    """最小 MQTT 3.1.1 QoS0 服务，供东西向控制路径验证。"""

    server = _ThreadingTCPServer((bind, port), _MqttHandler)
    server.log = JsonlLog(log_path)
    return server


def _mqtt_packet(first: int, payload: bytes) -> bytes:
    remaining = len(payload)
    encoded = bytearray()
    while True:
        digit = remaining % 128
        remaining //= 128
        if remaining:
            digit |= 0x80
        encoded.append(digit)
        if not remaining:
            break
    return bytes([first, *encoded]) + payload


def probe_mqtt(
    server: str,
    port: int,
    *,
    topic: str = "shadownet/control",
    timeout: float = 3.0,
) -> dict:
    if not topic or "\x00" in topic:
        raise ValueError("MQTT topic 非法")
    client_id = b"shadownet-probe"
    connect_payload = (
        struct.pack("!H", 4)
        + bytes([0x02])
        + struct.pack("!H", 30)
        + struct.pack("!H", len(client_id))
        + client_id
    )
    topic_bytes = topic.encode("utf-8")
    publish_payload = (
        struct.pack("!H", len(topic_bytes))
        + topic_bytes
        + b'{"probe":"east-west"}'
    )
    packets = (
        _mqtt_packet(0x10, connect_payload),
        _mqtt_packet(0x30, publish_payload),
        b"\xc0\x00",
        b"\xe0\x00",
    )
    connack = b""
    pingresp = b""
    with socket.create_connection((server, port), timeout=timeout) as conn:
        conn.sendall(packets[0])
        connack = conn.recv(4)
        conn.sendall(packets[1])
        conn.sendall(packets[2])
        pingresp = conn.recv(2)
        conn.sendall(packets[3])
    return {
        "ok": connack == b"\x20\x02\x00\x00" and pingresp == b"\xd0\x00",
        "connack": connack.hex(),
        "pingresp": pingresp.hex(),
        "topic": topic,
    }


class _ScriptedFaultHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        server = self.server
        log = server.log
        mode = server.mode
        try:
            self.request.recv(4096)
            log.write(
                {
                    "event": "service-fault",
                    "peer": self.client_address[0],
                    "mode": mode,
                }
            )
            if mode == "reset":
                self.request.setsockopt(
                    socket.SOL_SOCKET,
                    socket.SO_LINGER,
                    struct.pack("ii", 1, 0),
                )
                self.request.close()
                return
            if mode == "malformed":
                self.request.sendall(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 64\r\n\r\n{"
                )
                return
            raise ValueError(f"未知 service fault 模式: {mode!r}")
        except (OSError, ValueError):
            return


def serve_service_fault(
    bind: str,
    port: int,
    mode: str,
    log_path: str | Path | None = None,
) -> _ThreadingTCPServer:
    if mode not in {"reset", "malformed"}:
        raise ValueError("service fault 服务只接受 reset/malformed")
    server = _ThreadingTCPServer((bind, port), _ScriptedFaultHandler)
    server.mode = mode
    server.log = JsonlLog(log_path)
    return server


def ntp_reply(
    request: bytes,
    *,
    receive_time: float | None = None,
    offset_s: float = 0.0,
    stratum: int = 1,
) -> bytes:
    """把 48 字节 NTP 请求变成 Mode=4 响应；originate 回显请求的 transmit。"""
    if len(request) < 48:
        raise ValueError(f"NTP 请求必须是 48 字节，收到 {len(request)}")
    if not 1 <= stratum <= 15:
        raise ValueError("NTP stratum 必须在 1..15")
    now = (time.time() if receive_time is None else receive_time) + offset_s
    seconds = int(now) + NTP_EPOCH_OFFSET
    fraction = int((now % 1) * (1 << 32))
    stamp = struct.pack("!II", seconds & 0xFFFFFFFF, fraction)
    reply = bytearray(48)
    # RFC 5905 要求服务器回显请求版本；DCS 客户端发送 NTPv3。
    reply[0] = (request[0] & 0x38) | 0x04  # LI=0, VN=请求版本, Mode=4(server)
    reply[1] = stratum
    reply[2] = 4  # poll
    reply[3] = 0xEC  # precision = -20
    reply[12:16] = b"SHAD"
    reply[16:24] = stamp  # reference
    reply[24:32] = request[40:48]  # originate = 客户端的 transmit
    reply[32:40] = stamp  # receive
    reply[40:48] = stamp  # transmit
    return bytes(reply)


def ntp_fault_response(
    request: bytes,
    *,
    mode: str,
    offset_s: float = 0.0,
    receive_time: float | None = None,
    offset_from_request: bool = False,
) -> bytes | None:
    """按受控模式返回正常、偏移或静默 NTP，静默用于真实超时窗口。"""

    if mode not in {"sync", "offset", "timeout"}:
        raise ValueError(f"不支持的 NTP 故障模式: {mode!r}")
    if mode == "timeout":
        return None
    base_time = receive_time
    if offset_from_request:
        if len(request) < 48:
            raise ValueError(f"NTP 请求必须是 48 字节，收到 {len(request)}")
        seconds, fraction = struct.unpack("!II", request[40:48])
        if seconds:
            base_time = (
                seconds
                - NTP_EPOCH_OFFSET
                + fraction / float(1 << 32)
            )
    return ntp_reply(
        request,
        receive_time=base_time,
        offset_s=offset_s if mode == "offset" else 0.0,
    )


def serve_ntp(bind: str, port: int, log_path: str | Path | None = None) -> socket.socket:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((bind, port))
    sock.settimeout(1.0)
    return sock


def ntp_fault_server_loop(
    sock: socket.socket,
    log: JsonlLog,
    stop,
    *,
    mode: str = "sync",
    offset_s: float = 0.0,
    offset_from_request: bool = False,
) -> None:  # pragma: no cover - 线程
    while not stop.is_set():
        try:
            data, peer = sock.recvfrom(1024)
        except socket.timeout:
            continue
        except OSError:
            break
        try:
            reply = ntp_fault_response(
                data,
                mode=mode,
                offset_s=offset_s,
                offset_from_request=offset_from_request,
            )
            if reply is not None:
                sock.sendto(reply, peer)
            log.write(
                {
                    "event": "ntp",
                    "peer": peer[0],
                    "mode": data[0] & 0x07,
                    "fault_mode": mode,
                    "offset_s": offset_s if mode == "offset" else 0.0,
                    "offset_from_request": offset_from_request,
                    "dropped": reply is None,
                }
            )
        except (ValueError, OSError):
            continue


_DHCP_COOKIE = b"\x63\x82\x53\x63"


def _dhcpv4_options(data: bytes) -> dict[int, bytes]:
    options: dict[int, bytes] = {}
    offset = 240
    while offset < len(data):
        code = data[offset]
        offset += 1
        if code == 0:
            continue
        if code == 255:
            break
        if offset >= len(data):
            raise ValueError("DHCPv4 option 长度越界")
        length = data[offset]
        offset += 1
        end = offset + length
        if end > len(data):
            raise ValueError("DHCPv4 option 值越界")
        options[code] = data[offset:end]
        offset = end
    return options


def parse_dhcpv4_packet(data: bytes) -> dict:
    if len(data) < 240 or data[236:240] != _DHCP_COOKIE:
        raise ValueError("不是 DHCPv4 报文")
    options = _dhcpv4_options(data)
    message_type = options.get(53, b"\x00")[0]
    return {
        "op": data[0],
        "xid": struct.unpack("!I", data[4:8])[0],
        "ciaddr": str(ipaddress.IPv4Address(data[12:16])),
        "yiaddr": str(ipaddress.IPv4Address(data[16:20])),
        "chaddr": data[28:34].hex(),
        "message_type": message_type,
        "lease_s": (
            struct.unpack("!I", options[51])[0]
            if len(options.get(51, b"")) == 4
            else None
        ),
        "dns": (
            [
                str(ipaddress.IPv4Address(options[6][index : index + 4]))
                for index in range(0, len(options[6]), 4)
            ]
            if len(options.get(6, b"")) >= 4
            and len(options[6]) % 4 == 0
            else []
        ),
    }


def dhcpv4_reply(
    request: bytes,
    *,
    server_ip: str,
    offered_ip: str,
    router: str,
    lease_s: int = 120,
    dns: str | None = None,
) -> bytes:
    """生成 DHCPOFFER/DHCPACK；只实现验证所需的 DHCPv4 子集。"""

    parsed = parse_dhcpv4_packet(request)
    if isinstance(lease_s, bool) or not 1 <= lease_s <= 2**32 - 1:
        raise ValueError("DHCPv4 lease_s 必须在 1..4294967295")
    if parsed["message_type"] not in {1, 3}:
        raise ValueError("DHCPv4 只响应 DISCOVER/REQUEST")
    server = ipaddress.IPv4Address(server_ip)
    offered = ipaddress.IPv4Address(offered_ip)
    gateway = ipaddress.IPv4Address(router)
    options = bytearray()
    options.extend((53, 1, 2 if parsed["message_type"] == 1 else 5))
    options.extend((54, 4, *server.packed))
    options.extend((51, 4, *struct.pack("!I", lease_s)))
    options.extend((1, 4, *ipaddress.IPv4Network(f"{offered}/24", strict=False).netmask.packed))
    options.extend((3, 4, *gateway.packed))
    if dns:
        options.extend((6, 4, *ipaddress.IPv4Address(dns).packed))
    options.append(255)
    fixed = bytearray(236)
    fixed[0:4] = b"\x02\x01\x06\x00"
    fixed[4:8] = request[4:8]
    fixed[8:10] = request[8:10]
    fixed[10:12] = request[10:12]
    fixed[12:16] = b"\x00\x00\x00\x00"
    fixed[16:20] = offered.packed
    fixed[20:24] = server.packed
    fixed[24:28] = request[24:28]
    fixed[28:34] = request[28:34]
    return bytes(fixed) + _DHCP_COOKIE + bytes(options)


def build_dhcpv4_request(
    *,
    xid: int = 0x53484431,
    mac: bytes = b"\x02\x00\x00\x00\x00\x01",
) -> bytes:
    if len(mac) != 6:
        raise ValueError("DHCPv4 MAC 必须是 6 字节")
    fixed = bytearray(236)
    fixed[0:4] = b"\x01\x01\x06\x00"
    fixed[4:8] = struct.pack("!I", xid)
    fixed[28:34] = mac
    return bytes(fixed) + _DHCP_COOKIE + bytes((53, 1, 1, 255))


def serve_dhcpv4(
    bind: str,
    port: int = 67,
    log_path: str | Path | None = None,
) -> socket.socket:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((bind, port))
    sock.settimeout(0.5)
    return sock


def dhcpv4_server_loop(
    sock: socket.socket,
    *,
    server_ip: str,
    offered_ip: str,
    router: str,
    lease_s: int = 120,
    dns: str | None = None,
    log_path: str | Path | None = None,
    stop,
) -> None:  # pragma: no cover - 线程
    log = JsonlLog(log_path)
    while not stop.is_set():
        try:
            request, peer = sock.recvfrom(2048)
        except socket.timeout:
            continue
        except OSError:
            break
        try:
            reply = dhcpv4_reply(
                request,
                server_ip=server_ip,
                offered_ip=offered_ip,
                router=router,
                lease_s=lease_s,
                dns=dns,
            )
            parsed = parse_dhcpv4_packet(reply)
            sock.sendto(reply, peer)
            log.write(
                {
                    "event": "dhcpv4",
                    "peer": peer[0],
                    "message_type": parsed["message_type"],
                    "offered_ip": parsed["yiaddr"],
                    "lease_s": parsed["lease_s"],
                    "dns": parsed["dns"],
                }
            )
        except (ValueError, OSError):
            continue


def probe_dhcpv4(
    server: str,
    port: int,
    *,
    timeout: float = 2.0,
) -> dict:
    request = build_dhcpv4_request()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.sendto(request, (server, port))
        response, _peer = sock.recvfrom(2048)
    parsed = parse_dhcpv4_packet(response)
    return {"ok": parsed["op"] == 2 and parsed["message_type"] == 2, **parsed}


def parse_dhcpv6_packet(data: bytes) -> dict:
    if len(data) < 4:
        raise ValueError("DHCPv6 报文过短")
    options: dict[int, bytes] = {}
    offset = 4
    while offset + 4 <= len(data):
        code, length = struct.unpack("!HH", data[offset : offset + 4])
        offset += 4
        end = offset + length
        if end > len(data):
            raise ValueError("DHCPv6 option 长度越界")
        options[code] = data[offset:end]
        offset = end
    return {
        "message_type": data[0],
        "transaction_id": data[1:4],
        "options": options,
    }


def build_dhcpv6_request(
    *,
    message_type: int = 1,
    transaction_id: bytes = b"\x53\x48\x44",
    dns_requested: bool = True,
) -> bytes:
    if message_type not in {1, 3}:
        raise ValueError("DHCPv6 请求类型只支持 SOLICIT/REQUEST")
    if len(transaction_id) != 3:
        raise ValueError("DHCPv6 transaction_id 必须为 3 字节")
    client_id = b"\x00\x03\x00\x01" + b"\x02\x00\x00\x00\x00\x01"
    ia_na = struct.pack("!III", 1, 0, 0) + struct.pack(
        "!HH", 5, 0
    )
    options = (
        struct.pack("!HH", 1, len(client_id)) + client_id
        + struct.pack("!HH", 3, len(ia_na)) + ia_na
        + (struct.pack("!HH", 6, 0) if dns_requested else b"")
    )
    return bytes([message_type]) + transaction_id + options


def build_dhcpv6_reply(
    request: bytes,
    *,
    server_ip: str,
    prefix: str,
    dns: str | None = None,
    preferred_s: int = 120,
    valid_s: int = 180,
) -> bytes:
    parsed = parse_dhcpv6_packet(request)
    if parsed["message_type"] not in {1, 3}:
        raise ValueError("DHCPv6 只响应 SOLICIT/REQUEST")
    address = ipaddress.IPv6Network(prefix, strict=False).network_address + 1
    server_id = b"\x00\x03\x00\x01" + b"\x02\x00\x00\x00\x00\x02"
    client_id = parsed["options"].get(1, b"")
    options = bytearray()
    options.extend(struct.pack("!HH", 2, len(server_id)) + server_id)
    if client_id:
        options.extend(struct.pack("!HH", 1, len(client_id)) + client_id)
    iaaddr = (
        address.packed
        + struct.pack("!II", preferred_s, valid_s)
        + struct.pack("!HH", 5, 0)
    )
    ia_na = (
        struct.pack("!III", 1, preferred_s // 2, preferred_s)
        + struct.pack("!HH", 5, len(iaaddr))
        + iaaddr
    )
    options.extend(struct.pack("!HH", 3, len(ia_na)) + ia_na)
    if dns:
        dns_payload = ipaddress.IPv6Address(dns).packed
        options.extend(struct.pack("!HH", 23, len(dns_payload)) + dns_payload)
    response_type = 2 if parsed["message_type"] == 1 else 7
    return bytes([response_type]) + parsed["transaction_id"] + bytes(options)


def serve_dhcpv6(
    bind: str,
    port: int = 547,
    log_path: str | Path | None = None,
) -> socket.socket:
    sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((bind, port))
    sock.settimeout(0.5)
    return sock


def dhcpv6_server_loop(
    sock: socket.socket,
    *,
    server_ip: str,
    prefix: str,
    dns: str | None = None,
    log_path: str | Path | None = None,
    stop,
) -> None:  # pragma: no cover - 线程
    log = JsonlLog(log_path)
    while not stop.is_set():
        try:
            request, peer = sock.recvfrom(4096)
        except socket.timeout:
            continue
        except OSError:
            break
        try:
            reply = build_dhcpv6_reply(
                request,
                server_ip=server_ip,
                prefix=prefix,
                dns=dns,
            )
            parsed = parse_dhcpv6_packet(reply)
            sock.sendto(reply, peer)
            log.write(
                {
                    "event": "dhcpv6",
                    "peer": peer[0],
                    "message_type": parsed["message_type"],
                    "dns": dns,
                }
            )
        except (ValueError, OSError):
            continue


def probe_dhcpv6(
    server: str,
    port: int,
    *,
    timeout: float = 2.0,
) -> dict:
    request = build_dhcpv6_request()
    with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.sendto(request, (server, port))
        response, _peer = sock.recvfrom(4096)
    parsed = parse_dhcpv6_packet(response)
    return {
        "ok": parsed["message_type"] == 2,
        "message_type": parsed["message_type"],
        "transaction_matches": parsed["transaction_id"] == request[1:4],
        "dns_present": 23 in parsed["options"],
    }


def _icmpv6_checksum(packet: bytes, src: str, dst: str) -> int:
    source = ipaddress.IPv6Address(src).packed
    target = ipaddress.IPv6Address(dst).packed
    length = struct.pack("!I", len(packet))
    pseudo = source + target + b"\x00\x00\x00" + b"\x3a" + length
    data = pseudo + packet
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def build_router_advertisement(
    *,
    src: str,
    dst: str = "ff02::1",
    prefix: str,
    dns: str | None = None,
    lifetime_s: int = 1800,
) -> bytes:
    network = ipaddress.IPv6Network(prefix, strict=False)
    if network.prefixlen > 64:
        raise ValueError("RA 前缀长度不能大于 64")
    options = bytearray()
    prefix_option = (
        bytes((3, 4, network.prefixlen, 0xC0))
        + struct.pack("!III", lifetime_s, lifetime_s, 0)
        + network.network_address.packed
    )
    options.extend(prefix_option)
    if dns:
        dns_payload = ipaddress.IPv6Address(dns).packed
        options.extend(
            bytes((25, 3))
            + b"\x00\x00"
            + struct.pack("!I", 120)
            + dns_payload
        )
    packet = bytearray(
        bytes((134, 0, 0, 0))
        + bytes((64, 0))
        + struct.pack("!H", 1800)
        + struct.pack("!I", 0)
        + struct.pack("!I", 0)
        + options
    )
    checksum = _icmpv6_checksum(bytes(packet), src, dst)
    packet[2:4] = struct.pack("!H", checksum)
    return bytes(packet)


def parse_router_advertisement(data: bytes) -> dict:
    if len(data) < 16 or data[0] != 134:
        raise ValueError("不是 ICMPv6 RA")
    prefixes: list[dict[str, Any]] = []
    dns: list[str] = []
    offset = 16
    while offset + 2 <= len(data):
        option_type = data[offset]
        units = data[offset + 1]
        length = units * 8
        if length == 0 or offset + length > len(data):
            raise ValueError("RA option 长度非法")
        value = data[offset : offset + length]
        if option_type == 3 and length >= 32:
            prefixes.append(
                {
                    "prefix": str(
                        ipaddress.IPv6Network(
                            (
                                ipaddress.IPv6Address(value[16:32]),
                                value[2],
                            ),
                            strict=False,
                        )
                    ),
                    "valid_s": struct.unpack("!I", value[4:8])[0],
                    "preferred_s": struct.unpack("!I", value[8:12])[0],
                }
            )
        elif option_type == 25 and length >= 24:
            for index in range(8, length, 16):
                dns.append(str(ipaddress.IPv6Address(value[index : index + 16])))
        offset += length
    return {
        "router_lifetime_s": struct.unpack("!H", data[6:8])[0],
        "prefixes": prefixes,
        "dns": dns,
    }


def generate_cert(
    out_dir: str | Path,
    hosts: list[str],
    *,
    days: int = 2,
    not_before: str | None = None,
    not_after: str | None = None,
) -> tuple[Path, Path]:
    """生成自签证书；证书与私钥只落在运行目录，不入库。"""
    openssl = shutil.which("openssl")
    if openssl is None:
        raise RuntimeError("找不到 openssl：请先安装，或改用已提供的证书")
    if not hosts:
        raise ValueError("hosts 不能为空")
    directory = Path(out_dir)
    directory.mkdir(parents=True, exist_ok=True)
    cert, key = directory / "cert.pem", directory / "key.pem"
    san = ",".join(f"DNS:{host}" for host in dict.fromkeys(hosts))
    command = [
        openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
        "-days", str(days), "-subj", "/CN=shadownet.local",
        "-addext", f"subjectAltName={san}",
        "-keyout", str(key), "-out", str(cert),
    ]
    if not_before:
        command.extend(["-not_before", not_before])
    if not_after:
        command.extend(["-not_after", not_after])
    completed = subprocess.run(command, capture_output=True, text=True, check=False)
    if completed.returncode != 0:
        raise RuntimeError(f"openssl 生成证书失败: {completed.stderr.strip()[:300]}")
    return cert, key


def build_dns_query(name: str, *, query_id: int = 0x5348) -> bytes:
    """构造 A 记录查询报文。"""
    labels = name.rstrip(".").split(".")
    if not name or any(not label for label in labels):
        raise ValueError(f"非法域名: {name!r}")
    qname = b"".join(bytes([len(label)]) + label.encode("idna") for label in labels) + b"\x00"
    header = struct.pack("!HHHHHH", query_id, 0x0100, 1, 0, 0, 0)
    return header + qname + struct.pack("!HH", 1, 1)


def parse_dns_fault_rule(spec: str) -> DnsFaultRule:
    """解析 NAME=MODE[:VALUE]；rebind 的 VALUE 为逗号分隔的两个 IPv4。"""

    name, separator, raw = spec.partition("=")
    if not separator or not name.strip() or not raw.strip():
        raise ValueError(f"DNS 故障规则必须为 NAME=MODE[:VALUE]: {spec!r}")
    mode, colon, value = raw.strip().partition(":")
    if mode not in _DNS_FAULT_MODES:
        raise ValueError(f"不支持的 DNS 故障模式: {mode!r}")
    if mode in {"nxdomain", "drop"}:
        if colon:
            raise ValueError(f"DNS 模式 {mode} 不接受地址")
        return DnsFaultRule(name=name, mode=mode)
    if not colon or not value:
        raise ValueError(f"DNS 模式 {mode} 需要地址")
    if mode == "rebind":
        first, comma, second = value.partition(",")
        if not comma or not first or not second or "," in second:
            raise ValueError("rebind 必须提供两个逗号分隔的 IPv4")
        return DnsFaultRule(
            name=name,
            mode=mode,
            address=first,
            rebind_address=second,
        )
    return DnsFaultRule(name=name, mode=mode, address=value)


def _read_dns_name(data: bytes, offset: int, depth: int = 0) -> tuple[str, int]:
    labels: list[str] = []
    while True:
        if offset >= len(data) or depth > 8:
            raise ValueError("DNS 名称越界")
        length = data[offset]
        if length == 0:
            return ".".join(labels).lower(), offset + 1
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(data):
                raise ValueError("DNS 指针越界")
            pointer = ((length & 0x3F) << 8) | data[offset + 1]
            target, _ = _read_dns_name(data, pointer, depth + 1)
            if target:
                labels.append(target)
            return ".".join(labels).lower(), offset + 2
        if length > 63 or offset + 1 + length > len(data):
            raise ValueError("DNS 标签越界")
        labels.append(
            data[offset + 1 : offset + 1 + length].decode("ascii", "replace")
        )
        offset += 1 + length


def _dns_question(data: bytes) -> tuple[int, str, bytes] | None:
    if len(data) < 12:
        return None
    query_id, flags, qdcount, _an, _ns, _ar = struct.unpack("!HHHHHH", data[:12])
    if flags & 0x8000 or qdcount != 1:
        return None
    try:
        name, offset = _read_dns_name(data, 12)
    except ValueError:
        return None
    end = offset + 4
    if end > len(data):
        return None
    return query_id, name, data[12:end]


def dns_fault_reply(
    query: bytes,
    rules: dict[str, DnsFaultRule],
    counters: dict[str, int] | None = None,
) -> bytes | None:
    """返回 A/NXDOMAIN/rebind 应答；``drop`` 返回 None，形成真实 DNS 超时。"""

    parsed = _dns_question(query)
    if parsed is None:
        return None
    query_id, name, question = parsed
    count = 1
    if counters is not None:
        count = counters.get(name, 0) + 1
        counters[name] = count
    rule = rules.get(name, DnsFaultRule(name=name, mode="nxdomain"))
    if rule.mode == "drop":
        return None
    if rule.mode == "nxdomain":
        return struct.pack("!HHHHHH", query_id, 0x8183, 1, 0, 0, 0) + question
    address = (
        rule.rebind_address
        if rule.mode == "rebind" and count > 1
        else rule.address
    )
    if address is None:
        return None
    return (
        struct.pack("!HHHHHH", query_id, 0x8180, 1, 1, 0, 0)
        + question
        + b"\xc0\x0c"
        + struct.pack("!HHIH", 1, 1, 30, 4)
        + socket.inet_aton(address)
    )


def serve_dns_fault(
    bind: str,
    port: int,
    rules: dict[str, DnsFaultRule],
    log_path: str | Path | None = None,
) -> socket.socket:
    """绑定可控 DNS 服务；响应模式由调用方预先冻结。"""

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((bind, port))
    sock.settimeout(1.0)
    return sock


def dns_fault_server_loop(
    sock: socket.socket,
    rules: dict[str, DnsFaultRule],
    log_path: str | Path | None,
    stop,
) -> None:  # pragma: no cover - 线程
    """响应查询并记录每一次模式决策，供后续 flows/evidence 复核。"""

    log = JsonlLog(log_path)
    counters: dict[str, int] = {}
    while not stop.is_set():
        try:
            query, peer = sock.recvfrom(2048)
        except socket.timeout:
            continue
        except OSError:
            break
        parsed = _dns_question(query)
        if parsed is None:
            log.write({"event": "dns-fault", "peer": peer[0], "error": "malformed"})
            continue
        _query_id, name, _question = parsed
        reply = dns_fault_reply(query, rules, counters)
        rule = rules.get(name)
        parsed_reply = parse_dns_answer(reply) if reply else {}
        log.write(
            {
                "event": "dns-fault",
                "peer": peer[0],
                "name": name,
                "query_number": counters.get(name, 1),
                "mode": rule.mode if rule else "nxdomain",
                "rcode": parsed_reply.get("rcode"),
                "answer": parsed_reply.get("address"),
                "dropped": reply is None,
            }
        )
        if reply is not None:
            try:
                sock.sendto(reply, peer)
            except OSError:
                break


def parse_dns_answer(data: bytes) -> dict:
    """解析响应头与第一条 A 记录；不追求完整，够探测断即可。"""
    if len(data) < 12:
        raise ValueError("DNS 响应过短")
    _id, flags, qdcount, ancount, _ns, _ar = struct.unpack("!HHHHHH", data[:12])
    result = {"rcode": flags & 0x000F, "answers": ancount, "address": None, "qname": ""}
    offset = 12
    for _ in range(qdcount):
        offset = _skip_name(data, offset) + 4
    if ancount:
        offset = _skip_name(data, offset)
        if offset + 10 <= len(data):
            rtype, _rclass, _ttl, rdlength = struct.unpack("!HHIH", data[offset : offset + 10])
            value = data[offset + 10 : offset + 10 + rdlength]
            if rtype == 1 and rdlength == 4:
                result["address"] = socket.inet_ntoa(value)
    return result


def _skip_name(data: bytes, offset: int) -> int:
    while offset < len(data):
        length = data[offset]
        if length == 0:
            return offset + 1
        if length & 0xC0 == 0xC0:
            return offset + 2
        offset += 1 + length
    raise ValueError("DNS 名称越界")


def probe_dns(server: str, name: str, *, port: int = 53, timeout: float = 3.0) -> dict:
    query = build_dns_query(name)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.sendto(query, (server, port))
        data, _peer = sock.recvfrom(2048)
    result = parse_dns_answer(data)
    result["qname"] = name
    return result


def probe_ntp(server: str, *, port: int = 123, timeout: float = 3.0) -> bool:
    request = bytearray(48)
    request[0] = 0x23  # LI=0, VN=4, Mode=3(client)
    now = time.time()
    request[40:48] = struct.pack("!II", int(now) + NTP_EPOCH_OFFSET, 0)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.sendto(bytes(request), (server, port))
        data, _peer = sock.recvfrom(1024)
    if len(data) < 48 or (data[0] & 0x07) != 4:
        return False
    return data[24:32] == bytes(request[40:48])


def probe_dns_fault(
    server: str,
    name: str,
    kind: str,
    *,
    port: int = 53,
    address: str | None = None,
    rebind_address: str | None = None,
    timeout: float = 5.0,
) -> dict:
    """验证 DNS 故障实际生效；不把“服务没启动”误判成预期超时。"""

    if kind not in {"dns-nxdomain", "dns-timeout", "dns-wrong-a", "dns-rebind"}:
        raise ValueError(f"不是 DNS fault profile: {kind!r}")
    deadline = time.monotonic() + timeout
    ready_name = "fault-ready.shadownet.test"
    ready = None
    while time.monotonic() < deadline:
        try:
            ready = probe_dns(
                server,
                ready_name,
                port=port,
                timeout=min(0.5, max(0.1, deadline - time.monotonic())),
            )
        except OSError:
            time.sleep(0.05)
            continue
        if ready.get("rcode") == 3:
            break
        time.sleep(0.05)
    if not ready or ready.get("rcode") != 3:
        return {"ok": False, "error": "DNS 故障服务未就绪", "server": server}

    if kind == "dns-timeout":
        try:
            probe_dns(server, name, port=port, timeout=min(2.0, timeout))
        except (TimeoutError, socket.timeout):
            return {
                "ok": True,
                "kind": kind,
                "name": name,
                "observed": "timeout",
            }
        except OSError as exc:
            return {
                "ok": False,
                "kind": kind,
                "name": name,
                "error": f"DNS 故障服务不可用: {exc}",
            }
        return {
            "ok": False,
            "kind": kind,
            "name": name,
            "error": "预期超时但收到 DNS 应答",
        }

    if kind == "dns-rebind":
        if not address or not rebind_address:
            raise ValueError("dns-rebind 探针需要两个 IPv4")
        first = probe_dns(server, name, port=port, timeout=timeout)
        second = probe_dns(server, name, port=port, timeout=timeout)
        expected = [address, rebind_address]
        observed = [first.get("address"), second.get("address")]
        return {
            "ok": observed == expected,
            "kind": kind,
            "name": name,
            "expected": expected,
            "observed": observed,
        }

    answer = probe_dns(server, name, port=port, timeout=timeout)
    if kind == "dns-nxdomain":
        ok = answer.get("rcode") == 3 and answer.get("answers") == 0
        expected = {"rcode": 3, "answers": 0}
    else:
        if not address:
            raise ValueError("dns-wrong-a 探针需要错误 A 记录")
        ok = answer.get("address") == address
        expected = {"address": address}
    return {
        "ok": ok,
        "kind": kind,
        "name": name,
        "expected": expected,
        "observed": {
            "rcode": answer.get("rcode"),
            "answers": answer.get("answers"),
            "address": answer.get("address"),
        },
    }


def probe_ntp_fault(
    server: str,
    kind: str,
    *,
    port: int = 123,
    offset_s: float | None = None,
    timeout: float = 5.0,
    tolerance_s: float = 2.0,
) -> dict:
    """验证 NTP 同步、受控偏移或静默超时。"""

    if kind not in {"ntp-sync", "ntp-offset", "ntp-timeout"}:
        raise ValueError(f"不是 NTP fault profile: {kind!r}")
    request = bytearray(48)
    request[0] = 0x23
    local_sent = time.time()
    request[40:48] = struct.pack(
        "!II",
        int(local_sent) + NTP_EPOCH_OFFSET,
        int((local_sent % 1) * (1 << 32)),
    )

    if kind == "ntp-timeout":
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.settimeout(min(2.0, timeout))
            sock.sendto(bytes(request), (server, port))
            try:
                sock.recvfrom(1024)
            except (TimeoutError, socket.timeout):
                return {
                    "ok": True,
                    "kind": kind,
                    "server": server,
                    "observed": "timeout",
                }
            except OSError as exc:
                return {
                    "ok": False,
                    "kind": kind,
                    "server": server,
                    "error": f"NTP 故障服务不可用: {exc}",
                }
        finally:
            sock.close()
        return {
            "ok": False,
            "kind": kind,
            "server": server,
            "error": "预期超时但收到 NTP 应答",
        }

    deadline = time.monotonic() + timeout
    last_error = None
    while time.monotonic() < deadline:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.settimeout(min(0.5, max(0.1, deadline - time.monotonic())))
            sock.sendto(bytes(request), (server, port))
            reply, _peer = sock.recvfrom(1024)
            received = time.time()
        except OSError as exc:
            last_error = str(exc)
            time.sleep(0.05)
            continue
        finally:
            sock.close()
        if len(reply) < 48 or (reply[0] & 0x07) != 4:
            return {"ok": False, "kind": kind, "error": "NTP 应答格式非法"}
        seconds, fraction = struct.unpack("!II", reply[40:48])
        server_time = (
            seconds
            - NTP_EPOCH_OFFSET
            + fraction / float(1 << 32)
        )
        observed_offset = server_time - received
        expected_offset = float(offset_s or 0.0) if kind == "ntp-offset" else 0.0
        ok = abs(observed_offset - expected_offset) <= tolerance_s
        return {
            "ok": ok,
            "kind": kind,
            "server": server,
            "expected_offset_s": expected_offset,
            "observed_offset_s": observed_offset,
            "tolerance_s": tolerance_s,
        }
    return {
        "ok": False,
        "kind": kind,
        "server": server,
        "error": f"NTP 故障服务未就绪: {last_error or 'timeout'}",
    }


def _http_status_over_socket(
    server: str,
    port: int,
    host: str,
    *,
    https: bool,
    timeout: float,
) -> tuple[int, dict[str, str]]:
    sock = socket.create_connection((server, port), timeout=timeout)
    try:
        if https:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            sock = context.wrap_socket(sock, server_hostname=host)
        sock.sendall(
            f"GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode(
                "ascii"
            )
        )
        data = sock.recv(4096)
    finally:
        sock.close()
    head, _separator, _body = data.partition(b"\r\n\r\n")
    lines = head.split(b"\r\n")
    line = lines[0].decode("ascii", "replace")
    parts = line.split()
    if len(parts) < 2 or not parts[0].startswith("HTTP/"):
        raise ValueError(f"非法 HTTP 响应行: {line!r}")
    headers: dict[str, str] = {}
    for raw in lines[1:]:
        name, separator, value = raw.decode("ascii", "replace").partition(":")
        if separator:
            headers[name.strip().lower()] = value.strip()
    return int(parts[1]), headers


def probe_service_fault(
    server: str,
    port: int,
    kind: str,
    *,
    host: str,
    status: int | None = None,
    cert: str | Path | None = None,
    timeout: float = 5.0,
) -> dict:
    """验证服务异常模式本身，不把连接失败解释成设备行为。"""

    if kind in {"http-status", "https-status"}:
        if status is None:
            raise ValueError(f"{kind} 需要预期状态码")
        observed, headers = _http_status_over_socket(
            server,
            port,
            host,
            https=kind.startswith("https-"),
            timeout=timeout,
        )
        return {
            "ok": observed == status,
            "kind": kind,
            "expected_status": status,
            "observed_status": observed,
            "retry_after": headers.get("retry-after"),
        }

    if kind in {"tls-cert-invalid", "tls-cert-expired"}:
        if cert is None:
            raise ValueError(f"{kind} 需要受控证书路径")
        context = ssl.create_default_context(cafile=str(cert))
        sock = socket.create_connection((server, port), timeout=timeout)
        try:
            context.wrap_socket(sock, server_hostname=host)
        except ssl.SSLCertVerificationError as exc:
            return {
                "ok": True,
                "kind": kind,
                "host": host,
                "observed": (
                    "certificate-expired"
                    if "expired" in str(exc).lower()
                    else "certificate-verification-failed"
                ),
                "error": str(exc),
            }
        else:
            sock.close()
            return {
                "ok": False,
                "kind": kind,
                "host": host,
                "error": "证书异常时仍完成可信 TLS 握手",
            }

    if kind == "tls-reset":
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        sock = socket.create_connection((server, port), timeout=timeout)
        try:
            context.wrap_socket(sock, server_hostname=host)
        except (OSError, ssl.SSLError):
            return {"ok": True, "kind": kind, "observed": "tls-reset"}
        else:
            sock.close()
            return {
                "ok": False,
                "kind": kind,
                "error": "预期 TLS 重置但握手成功",
            }

    if kind == "http-malformed":
        sock = socket.create_connection((server, port), timeout=timeout)
        try:
            sock.sendall(
                f"GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode(
                    "ascii"
                )
            )
            data = sock.recv(4096)
        finally:
            sock.close()
        malformed = data == b"HTTP/1.1 200 OK\r\nContent-Length: 64\r\n\r\n{"
        return {
            "ok": malformed,
            "kind": kind,
            "observed_bytes": len(data),
            "observed": data.decode("ascii", "replace"),
        }

    if kind == "https-unreachable":
        try:
            sock = socket.create_connection((server, port), timeout=min(1.0, timeout))
        except OSError as exc:
            return {
                "ok": True,
                "kind": kind,
                "observed": "unreachable",
                "error": str(exc),
            }
        sock.close()
        return {
            "ok": False,
            "kind": kind,
            "error": "预期服务不可达但仍可建立 TCP 连接",
        }

    raise ValueError(f"不是 service fault profile: {kind!r}")


def _port_open(addr: str, port: int, *, timeout: float = 0.5) -> bool:
    try:
        with socket.create_connection((addr, port), timeout=timeout):
            return True
    except OSError:
        return False


def wait_listen(
    targets: list[tuple[str, int]], *, timeout: float = 15.0, interval: float = 0.2
) -> list[tuple[str, int]]:
    """轮询直到所有 TCP 端口可连；返回仍不可连的目标（空列表即全部就绪）。

    假服务是后台进程，冷启动（尤其 /mnt/e 上的 Python 导入）可能慢于紧随其后的探针，
    不等就发探针会把“还没起完”误判成“策略拦截”。
    """
    deadline = time.monotonic() + timeout
    pending = list(targets)
    while pending:
        pending = [item for item in pending if not _port_open(*item)]
        if not pending or time.monotonic() >= deadline:
            break
        time.sleep(interval)
    return pending


def _json_print(payload: dict) -> None:
    print(json.dumps(payload, ensure_ascii=False))


def _serve_until_interrupt(
    server: socketserver.BaseServer,
) -> int:  # pragma: no cover - 阻塞
    try:
        server.serve_forever(poll_interval=0.2)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="shadownet.services", description="影子网络假服务")
    sub = parser.add_subparsers(dest="command", required=True)

    for name in ("http", "https"):
        item = sub.add_parser(name)
        item.add_argument("--bind", required=True)
        item.add_argument("--port", type=int, required=True)
        item.add_argument("--log", default=None)
        item.add_argument("--service", default=name)
        item.add_argument("--status", type=int, default=200)
        item.add_argument("--retry-after-s", type=int, default=None)
        if name == "https":
            item.add_argument("--cert", required=True)
            item.add_argument("--key", required=True)

    for name in ("rtsp", "onvif", "mqtt"):
        item = sub.add_parser(name)
        item.add_argument("--bind", required=True)
        item.add_argument("--port", type=int, required=True)
        item.add_argument("--log", default=None)

    ntp = sub.add_parser("ntp")
    ntp.add_argument("--bind", required=True)
    ntp.add_argument("--port", type=int, default=123)
    ntp.add_argument("--log", default=None)
    ntp.add_argument("--mode", choices=["sync", "offset", "timeout"], default="sync")
    ntp.add_argument("--offset-s", type=float, default=0.0)
    ntp.add_argument(
        "--offset-from-request",
        action="store_true",
        help="以设备请求携带的 transmit 时间作为偏移基准",
    )

    dns_fault = sub.add_parser("dns-fault")
    dns_fault.add_argument("--bind", required=True)
    dns_fault.add_argument("--port", type=int, default=53)
    dns_fault.add_argument("--log", default=None)
    dns_fault.add_argument("--rule", action="append", required=True)

    service_fault = sub.add_parser("service-fault")
    service_fault.add_argument("--bind", required=True)
    service_fault.add_argument("--port", type=int, required=True)
    service_fault.add_argument("--mode", required=True, choices=["reset", "malformed"])
    service_fault.add_argument("--log", default=None)

    cert = sub.add_parser("cert")
    cert.add_argument("--out-dir", required=True)
    cert.add_argument("--hosts", required=True)
    cert.add_argument("--days", type=int, default=2)
    cert.add_argument("--not-before", default=None)
    cert.add_argument("--not-after", default=None)

    dns_probe = sub.add_parser("dns-probe")
    dns_probe.add_argument("--server", required=True)
    dns_probe.add_argument("--name", required=True)
    dns_probe.add_argument("--port", type=int, default=53)
    dns_probe.add_argument("--timeout", type=float, default=3.0)

    ntp_probe = sub.add_parser("ntp-probe")
    ntp_probe.add_argument("--server", required=True)
    ntp_probe.add_argument("--port", type=int, default=123)
    ntp_probe.add_argument("--timeout", type=float, default=3.0)

    for name in ("rtsp", "onvif", "mqtt"):
        item = sub.add_parser(f"{name}-probe")
        item.add_argument("--server", required=True)
        item.add_argument("--port", type=int, required=True)
        item.add_argument("--timeout", type=float, default=3.0)
        if name == "mqtt":
            item.add_argument("--topic", default="shadownet/control")

    fault_check = sub.add_parser("fault-check")
    fault_check.add_argument(
        "--kind",
        required=True,
        choices=[
            "dns-nxdomain",
            "dns-timeout",
            "dns-wrong-a",
            "dns-rebind",
            "ntp-sync",
            "ntp-offset",
            "ntp-timeout",
        ],
    )
    fault_check.add_argument("--server", required=True)
    fault_check.add_argument("--name", default=None)
    fault_check.add_argument("--address", default=None)
    fault_check.add_argument("--rebind-address", default=None)
    fault_check.add_argument("--offset-s", type=float, default=None)
    fault_check.add_argument("--timeout", type=float, default=5.0)

    service_fault_check = sub.add_parser("service-fault-check")
    service_fault_check.add_argument(
        "--kind",
        required=True,
        choices=[
            "http-status",
            "https-status",
            "tls-cert-invalid",
            "tls-cert-expired",
            "tls-reset",
            "http-malformed",
            "https-unreachable",
        ],
    )
    service_fault_check.add_argument("--server", required=True)
    service_fault_check.add_argument("--port", type=int, required=True)
    service_fault_check.add_argument("--host", required=True)
    service_fault_check.add_argument("--status", type=int, default=None)
    service_fault_check.add_argument("--cert", default=None)
    service_fault_check.add_argument("--timeout", type=float, default=5.0)

    wait = sub.add_parser("wait-listen")
    wait.add_argument("--addr", action="append", required=True, help="ip:port，可重复")
    wait.add_argument("--timeout", type=float, default=15.0)

    args = parser.parse_args(argv)

    if args.command in {"http", "https"}:
        if args.command == "http":
            server = serve_http(
                args.bind,
                args.port,
                args.log,
                service=args.service,
                status=args.status,
                retry_after_s=args.retry_after_s,
            )
        else:
            server = serve_https(
                args.bind,
                args.port,
                args.cert,
                args.key,
                args.log,
                service=args.service,
                status=args.status,
                retry_after_s=args.retry_after_s,
            )
        _json_print(
            {
                "event": "listen",
                "kind": args.command,
                "bind": args.bind,
                "port": args.port,
                "status": args.status,
            }
        )
        return _serve_until_interrupt(server)

    if args.command in {"rtsp", "onvif", "mqtt"}:
        server = {
            "rtsp": serve_rtsp,
            "onvif": serve_onvif,
            "mqtt": serve_mqtt,
        }[args.command](args.bind, args.port, args.log)
        _json_print(
            {
                "event": "listen",
                "kind": args.command,
                "bind": args.bind,
                "port": args.port,
            }
        )
        return _serve_until_interrupt(server)

    if args.command == "ntp":
        import threading

        sock = serve_ntp(args.bind, args.port, args.log)
        stop = threading.Event()
        thread = threading.Thread(
            target=ntp_fault_server_loop,
            args=(sock, JsonlLog(args.log), stop),
            kwargs={
                "mode": args.mode,
                "offset_s": args.offset_s,
                "offset_from_request": args.offset_from_request,
            },
            daemon=True,
        )
        thread.start()
        _json_print(
            {
                "event": "listen",
                "kind": "ntp",
                "bind": args.bind,
                "port": args.port,
                "mode": args.mode,
                "offset_s": args.offset_s if args.mode == "offset" else 0.0,
                "offset_from_request": args.offset_from_request,
            }
        )
        try:
            while True:
                time.sleep(0.5)
        except KeyboardInterrupt:
            stop.set()
            sock.close()
        return 0

    if args.command == "dns-fault":
        import threading

        rules = {
            rule.name: rule
            for rule in (parse_dns_fault_rule(item) for item in args.rule)
        }
        sock = serve_dns_fault(args.bind, args.port, rules, args.log)
        stop = threading.Event()
        thread = threading.Thread(
            target=dns_fault_server_loop,
            args=(sock, rules, args.log, stop),
            daemon=True,
        )
        thread.start()
        _json_print(
            {
                "event": "listen",
                "kind": "dns-fault",
                "bind": args.bind,
                "port": args.port,
                "rules": {name: rule.mode for name, rule in rules.items()},
            }
        )
        try:
            while True:
                time.sleep(0.5)
        except KeyboardInterrupt:
            stop.set()
            sock.close()
        return 0

    if args.command == "service-fault":
        server = serve_service_fault(
            args.bind,
            args.port,
            args.mode,
            args.log,
        )
        _json_print(
            {
                "event": "listen",
                "kind": "service-fault",
                "bind": args.bind,
                "port": args.port,
                "mode": args.mode,
            }
        )
        return _serve_until_interrupt(server)

    if args.command == "cert":
        hosts = [item.strip() for item in args.hosts.split(",") if item.strip()]
        cert_path, key_path = generate_cert(
            args.out_dir,
            hosts,
            days=args.days,
            not_before=args.not_before,
            not_after=args.not_after,
        )
        _json_print({"event": "cert", "cert": str(cert_path), "key": str(key_path)})
        return 0

    if args.command == "dns-probe":
        try:
            result = probe_dns(args.server, args.name, port=args.port, timeout=args.timeout)
        except (OSError, ValueError) as exc:
            _json_print({"event": "dns-probe", "ok": False, "error": str(exc)})
            return 1
        result.update({"event": "dns-probe", "ok": result["rcode"] == 0 and result["answers"] > 0})
        _json_print(result)
        return 0 if result["ok"] else 1

    if args.command == "ntp-probe":
        try:
            ok = probe_ntp(args.server, port=args.port, timeout=args.timeout)
        except OSError as exc:
            _json_print({"event": "ntp-probe", "ok": False, "error": str(exc)})
            return 1
        _json_print({"event": "ntp-probe", "ok": ok})
        return 0 if ok else 1

    if args.command in {"rtsp-probe", "onvif-probe", "mqtt-probe"}:
        try:
            if args.command == "rtsp-probe":
                result = probe_rtsp(
                    args.server,
                    args.port,
                    timeout=args.timeout,
                )
            elif args.command == "onvif-probe":
                result = probe_onvif(
                    args.server,
                    args.port,
                    timeout=args.timeout,
                )
            else:
                result = probe_mqtt(
                    args.server,
                    args.port,
                    topic=args.topic,
                    timeout=args.timeout,
                )
        except (OSError, ValueError) as exc:
            result = {"ok": False, "error": str(exc)}
        _json_print({"event": args.command, **result})
        return 0 if result["ok"] else 1

    if args.command == "fault-check":
        try:
            if args.kind.startswith("dns-"):
                if not args.name:
                    raise ValueError("DNS fault-check 需要 --name")
                result = probe_dns_fault(
                    args.server,
                    args.name,
                    args.kind,
                    address=args.address,
                    rebind_address=args.rebind_address,
                    timeout=args.timeout,
                )
            else:
                result = probe_ntp_fault(
                    args.server,
                    args.kind,
                    offset_s=args.offset_s,
                    timeout=args.timeout,
                )
        except (OSError, ValueError) as exc:
            result = {"ok": False, "kind": args.kind, "error": str(exc)}
        _json_print({"event": "fault-check", **result})
        return 0 if result["ok"] else 1

    if args.command == "service-fault-check":
        try:
            result = probe_service_fault(
                args.server,
                args.port,
                args.kind,
                host=args.host,
                status=args.status,
                cert=args.cert,
                timeout=args.timeout,
            )
        except (OSError, ValueError, ssl.SSLError) as exc:
            result = {"ok": False, "kind": args.kind, "error": str(exc)}
        _json_print({"event": "service-fault-check", **result})
        return 0 if result["ok"] else 1

    if args.command == "wait-listen":
        targets: list[tuple[str, int]] = []
        for item in args.addr:
            host, _, port = item.rpartition(":")
            if not host or not port.isdigit():
                _json_print({"event": "wait-listen", "ok": False, "error": f"非法地址: {item}"})
                return 2
            targets.append((host, int(port)))
        pending = wait_listen(targets, timeout=args.timeout)
        _json_print(
            {
                "event": "wait-listen",
                "ok": not pending,
                "pending": [f"{host}:{port}" for host, port in pending],
            }
        )
        return 0 if not pending else 1

    return 2


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
