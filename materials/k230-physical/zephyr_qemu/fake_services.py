#!/usr/bin/env python3
"""Minimal zero-dependency shadow DNS + HTTP services for Zephyr QEMU demo."""

import http.server
import socket
import socketserver
import struct
import sys
import threading
import time

DNS_RECORDS = {
    "api.allowed.test": "192.0.2.10",
    "telemetry.unregistered.test": "192.0.2.20",
}


def log(msg: str) -> None:
    ts = time.strftime("%H:%M:%S")
    print(f"[{ts}] {msg}", flush=True)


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
        flags = struct.pack("!H", 0x8180)  # Standard response, NoError
        counts = struct.pack("!HHHH", 1, 1, 0, 0)
        answer = (
            struct.pack("!HHHIH", 0xC00C, 1, 1, 60, 4)
            + socket.inet_aton(ip)
        )
        return qname, ip, tid + flags + counts + question + answer
    else:
        flags = struct.pack("!H", 0x8183)  # NXDOMAIN
        counts = struct.pack("!HHHH", 1, 0, 0, 0)
        return qname, None, tid + flags + counts + question


def run_dns_server(bind_ip: str = "192.0.2.2", port: int = 53) -> None:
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
        log(f"DNS {addr[0]}:{addr[1]} -> {qname} => {ip or 'NXDOMAIN'}")


def make_http_handler(service_name: str):
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            host = self.headers.get("Host", "-")
            ua = self.headers.get("User-Agent", "-")
            log(f"HTTP[{service_name}] {self.client_address[0]} GET {self.path} (Host={host}, UA={ua})")
            body = f'{{"service":"{service_name}","status":"ok"}}\n'.encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format, *args):
            return  # silence default stderr logging

    return Handler


def run_http_server(bind_ip: str, port: int, name: str) -> None:
    socketserver.TCPServer.allow_reuse_address = True
    httpd = socketserver.TCPServer((bind_ip, port), make_http_handler(name))
    log(f"Fake HTTP[{name}] listening on {bind_ip}:{port}")
    httpd.serve_forever()


def main() -> None:
    threads = [
        threading.Thread(target=run_dns_server, args=("192.0.2.2", 53), daemon=True),
        threading.Thread(target=run_http_server, args=("192.0.2.10", 8080, "ALLOWED_API"), daemon=True),
        threading.Thread(target=run_http_server, args=("192.0.2.20", 9090, "UNREG_TELEMETRY"), daemon=True),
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
