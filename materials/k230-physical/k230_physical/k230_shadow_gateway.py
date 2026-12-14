#!/usr/bin/env python3
"""Host-side shadow services on enp8s0 (192.168.100.0/24) for physical K230 camera testing.

Binds ONLY to isolated enp8s0 shadow IPs:
  - 192.168.100.1:53   Fake DNS
  - 192.168.100.10:123 Fake NTP (allowed)
  - 192.168.100.10:18080 Fake HTTP ALLOWED_API (allowed)
  - 192.168.100.20:9090 Fake HTTP UNREG_TELEMETRY (denied under policy)
  - 192.168.100.20:8443 Fake TCP NOSNI_C2 (denied under policy)
"""

import http.server
import socket
import socketserver
import struct
import sys
import threading
import time

DNS_RECORDS = {
    "ntp.campus.test": "192.168.100.10",
    "api.allowed.test": "192.168.100.10",
    "telemetry.unregistered.test": "192.168.100.20",
    "cloud-c2.unregistered.test": "192.168.100.20",
}


def log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def parse_qname(data: bytes, offset: int) -> tuple[str, int]:
    labels = []
    while offset < len(data):
        length = data[offset]
        offset += 1
        if length == 0:
            break
        labels.append(data[offset : offset + length].decode("ascii", errors="replace"))
        offset += length
    return ".".join(labels).lower(), offset


def build_dns_response(query: bytes) -> tuple[str, str | None, bytes]:
    tid = query[:2]
    qname, end_offset = parse_qname(query, 12)
    question = query[12 : end_offset + 4]
    ip = DNS_RECORDS.get(qname)
    if ip:
        flags = struct.pack("!H", 0x8180)
        counts = struct.pack("!HHHH", 1, 1, 0, 0)
        answer = struct.pack("!HHHIH", 0xC00C, 1, 1, 60, 4) + socket.inet_aton(ip)
        return qname, ip, tid + flags + counts + question + answer
    flags = struct.pack("!H", 0x8183)
    counts = struct.pack("!HHHH", 1, 0, 0, 0)
    return qname, None, tid + flags + counts + question


def run_dns(bind_ip: str = "192.168.100.1", port: int = 53) -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((bind_ip, port))
    log(f"Fake DNS listening on {bind_ip}:{port}")
    while True:
        data, addr = sock.recvfrom(512)
        if len(data) < 12:
            continue
        qname, ip, resp = build_dns_response(data)
        sock.sendto(resp, addr)
        log(f"DNS {addr[0]} -> {qname} => {ip or 'NXDOMAIN'}")


def run_ntp(bind_ip: str = "192.168.100.10", port: int = 123) -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((bind_ip, port))
    log(f"Fake NTP listening on {bind_ip}:{port}")
    while True:
        data, addr = sock.recvfrom(128)
        # Minimal 48-byte NTP server response (LI=0, VN=3, Mode=4 -> 0x1c)
        reply = b"\x1c\x02\x06\xec" + b"\x00" * 44
        sock.sendto(reply, addr)
        log(f"NTP[ALLOWED] {addr[0]}:{addr[1]} -> 48B reply")


def make_http_handler(name: str):
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            log(f"HTTP[{name}] {self.client_address[0]} GET {self.path} (Host={self.headers.get('Host', '-')})")
            body = f'{{"service":"{name}","status":"ok"}}\n'.encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format, *args):
            return

    return Handler


def run_http(bind_ip: str, port: int, name: str) -> None:
    socketserver.TCPServer.allow_reuse_address = True
    httpd = socketserver.TCPServer((bind_ip, port), make_http_handler(name))
    log(f"Fake HTTP[{name}] listening on {bind_ip}:{port}")
    httpd.serve_forever()


def run_raw_tcp(bind_ip: str = "192.168.100.20", port: int = 8443) -> None:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((bind_ip, port))
    srv.listen(4)
    log(f"Fake TCP[NOSNI_C2] listening on {bind_ip}:{port}")
    while True:
        conn, addr = srv.accept()
        try:
            conn.settimeout(1.5)
            data = conn.recv(256)
            log(f"TCP[DENIED:NOSNI_C2] {addr[0]}:{addr[1]} -> {len(data)}B ({data[:24]!r})")
            conn.sendall(b"ACK_SHADOW_C2\n")
        except Exception:
            pass
        finally:
            conn.close()


def main() -> None:
    threads = [
        threading.Thread(target=run_dns, daemon=True),
        threading.Thread(target=run_ntp, daemon=True),
        threading.Thread(target=run_http, args=("192.168.100.10", 18080, "ALLOWED_API"), daemon=True),
        threading.Thread(target=run_http, args=("192.168.100.20", 9090, "DENIED_TELEMETRY"), daemon=True),
        threading.Thread(target=run_raw_tcp, daemon=True),
    ]
    for t in threads:
        t.start()
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        sys.exit(0)


if __name__ == "__main__":
    main()
