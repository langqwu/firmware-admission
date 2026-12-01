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
import json
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

__all__ = [
    "NTP_EPOCH_OFFSET",
    "build_dns_query",
    "generate_cert",
    "main",
    "ntp_reply",
    "parse_dns_answer",
    "serve_http",
    "serve_ntp",
    "probe_dns",
    "wait_listen",
    "probe_ntp",
]

NTP_EPOCH_OFFSET = 2_208_988_800  # 1900-01-01 → 1970-01-01 的秒数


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


def _http_handler(log: JsonlLog, service: str):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "shadownet"

        def _respond(self) -> None:
            host = self.headers.get("Host", "")
            body = json.dumps(
                {"service": service, "host": host, "path": self.path}, ensure_ascii=False
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)
            log.write(
                {
                    "event": "request",
                    "service": service,
                    "method": self.command,
                    "path": self.path,
                    "host": host,
                    "peer": self.client_address[0],
                    "status": 200,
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
    bind: str, port: int, log_path: str | Path | None = None, *, service: str = "shadownet"
) -> ThreadingHTTPServer:
    server = ThreadingHTTPServer((bind, port), _http_handler(JsonlLog(log_path), service))
    return server


def serve_https(
    bind: str,
    port: int,
    cert: str | Path,
    key: str | Path,
    log_path: str | Path | None = None,
    *,
    service: str = "shadownet",
) -> ThreadingHTTPServer:
    """起 HTTPS；SNI 写进同一个 JSONL，供 SN-5 识别设备到底访问了哪个域名。"""
    log = JsonlLog(log_path)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(cert), str(key))

    def _on_sni(_socket, name: str | None, _ctx) -> None:
        log.write({"event": "sni", "service": service, "sni": name or ""})

    context.set_servername_callback(_on_sni)
    server = ThreadingHTTPServer((bind, port), _http_handler(log, service))
    server.socket = context.wrap_socket(server.socket, server_side=True)
    return server


def ntp_reply(request: bytes, *, receive_time: float | None = None) -> bytes:
    """把 48 字节 NTP 请求变成 Mode=4 响应；originate 回显请求的 transmit。"""
    if len(request) < 48:
        raise ValueError(f"NTP 请求必须是 48 字节，收到 {len(request)}")
    now = time.time() if receive_time is None else receive_time
    seconds = int(now) + NTP_EPOCH_OFFSET
    fraction = int((now % 1) * (1 << 32))
    stamp = struct.pack("!II", seconds & 0xFFFFFFFF, fraction)
    reply = bytearray(48)
    reply[0] = 0x24  # LI=0, VN=4, Mode=4(server)
    reply[1] = 1  # stratum
    reply[2] = 4  # poll
    reply[3] = 0xEC  # precision = -20
    reply[12:16] = b"SHAD"
    reply[16:24] = stamp  # reference
    reply[24:32] = request[40:48]  # originate = 客户端的 transmit
    reply[32:40] = stamp  # receive
    reply[40:48] = stamp  # transmit
    return bytes(reply)


def serve_ntp(bind: str, port: int, log_path: str | Path | None = None) -> socket.socket:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((bind, port))
    sock.settimeout(1.0)
    return sock


def _ntp_loop(sock: socket.socket, log: JsonlLog, stop) -> None:  # pragma: no cover - 线程
    while not stop.is_set():
        try:
            data, peer = sock.recvfrom(1024)
        except socket.timeout:
            continue
        except OSError:
            break
        try:
            sock.sendto(ntp_reply(data), peer)
            log.write({"event": "ntp", "peer": peer[0], "mode": data[0] & 0x07})
        except (ValueError, OSError):
            continue


def generate_cert(
    out_dir: str | Path, hosts: list[str], *, days: int = 2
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


def _serve_until_interrupt(server: ThreadingHTTPServer) -> int:  # pragma: no cover - 阻塞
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
        if name == "https":
            item.add_argument("--cert", required=True)
            item.add_argument("--key", required=True)

    ntp = sub.add_parser("ntp")
    ntp.add_argument("--bind", required=True)
    ntp.add_argument("--port", type=int, default=123)
    ntp.add_argument("--log", default=None)

    cert = sub.add_parser("cert")
    cert.add_argument("--out-dir", required=True)
    cert.add_argument("--hosts", required=True)
    cert.add_argument("--days", type=int, default=2)

    dns_probe = sub.add_parser("dns-probe")
    dns_probe.add_argument("--server", required=True)
    dns_probe.add_argument("--name", required=True)
    dns_probe.add_argument("--port", type=int, default=53)
    dns_probe.add_argument("--timeout", type=float, default=3.0)

    ntp_probe = sub.add_parser("ntp-probe")
    ntp_probe.add_argument("--server", required=True)
    ntp_probe.add_argument("--port", type=int, default=123)
    ntp_probe.add_argument("--timeout", type=float, default=3.0)

    wait = sub.add_parser("wait-listen")
    wait.add_argument("--addr", action="append", required=True, help="ip:port，可重复")
    wait.add_argument("--timeout", type=float, default=15.0)

    args = parser.parse_args(argv)

    if args.command in {"http", "https"}:
        if args.command == "http":
            server = serve_http(args.bind, args.port, args.log, service=args.service)
        else:
            server = serve_https(
                args.bind, args.port, args.cert, args.key, args.log, service=args.service
            )
        _json_print({"event": "listen", "kind": args.command, "bind": args.bind, "port": args.port})
        return _serve_until_interrupt(server)

    if args.command == "ntp":
        import threading

        sock = serve_ntp(args.bind, args.port, args.log)
        stop = threading.Event()
        thread = threading.Thread(
            target=_ntp_loop, args=(sock, JsonlLog(args.log), stop), daemon=True
        )
        thread.start()
        _json_print({"event": "listen", "kind": "ntp", "bind": args.bind, "port": args.port})
        try:
            while True:
                time.sleep(0.5)
        except KeyboardInterrupt:
            stop.set()
            sock.close()
        return 0

    if args.command == "cert":
        hosts = [item.strip() for item in args.hosts.split(",") if item.strip()]
        cert_path, key_path = generate_cert(args.out_dir, hosts, days=args.days)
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
