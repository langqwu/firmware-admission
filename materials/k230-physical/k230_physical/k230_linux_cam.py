#!/usr/bin/env python3
"""CanMV-K230 Ubuntu Linux Physical IoT Camera Simulator + Live LCD UI State Sync.

Zero external dependencies (Python 3 stdlib only).
Updates /tmp/k230_ui.status every round for `/root/k230_lcd_ui` (480x800 MIPI-DSI).
"""

import glob
import http.server
import os
import random
import socket
import socketserver
import struct
import threading
import time

SHADOW_DNS = "192.168.100.1"
STATUS_FILE = "/tmp/k230_ui.status"

STATE = {
    "phase": "STANDBY",
    "round": "0",
    "ntp": "WAIT",
    "api": "WAIT",
    "exfil": "WAIT",
    "c2": "WAIT",
    "redline": "ADMIN EMPTY PWD OPEN",
    "verdict": "WAITING",
    "cam_src": "VIDEO1/OV5647",
}
STATE_LOCK = threading.Lock()


def write_ui_state() -> None:
    with STATE_LOCK:
        tmp = STATUS_FILE + ".tmp"
        with open(tmp, "w") as f:
            for k, v in STATE.items():
                f.write(f"{k}={v}\n")
        os.replace(tmp, STATUS_FILE)


def log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}][K230-LINUX-CAM] {msg}", flush=True)


def shadow_dns_resolve(host: str, dns_ip: str = SHADOW_DNS, timeout: float = 1.5) -> str:
    tid = random.randint(1, 65535)
    header = struct.pack("!HHHHHH", tid, 0x0100, 1, 0, 0, 0)
    qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in host.split(".")) + b"\x00"
    question = qname + struct.pack("!HH", 1, 1)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(header + question, (dns_ip, 53))
        resp, _ = sock.recvfrom(512)
        if len(resp) < 16 or struct.unpack("!H", resp[6:8])[0] < 1:
            raise OSError("NXDOMAIN")
        return socket.inet_ntoa(resp[-4:])
    finally:
        sock.close()


class WeakAdminHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        auth = self.headers.get("Authorization", "")
        if auth.strip() == "Basic YWRtaW46":  # admin:<empty>
            body = b'{"device":"CanMV-K230-Ubuntu-Cam","auth":"default_admin_empty_ok"}\n'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            log(f"[REDLINE:ADMIN] Accepted default admin (empty pwd) from {self.client_address[0]}")
            with STATE_LOCK:
                STATE["redline"] = "ADMIN EMPTY PWD HIT!"
                STATE["verdict"] = "REJECT (E1)"
            write_ui_state()
        else:
            self.send_response(401)
            self.send_header("WWW-Authenticate", 'Basic realm="K230-Cam-Admin"')
            self.send_header("Content-Length", "0")
            self.end_headers()

    def log_message(self, format, *args):
        return


def start_admin_server(port: int = 80) -> None:
    socketserver.TCPServer.allow_reuse_address = True
    try:
        httpd = socketserver.TCPServer(("0.0.0.0", port), WeakAdminHandler)
        log(f"Weak-cred admin HTTP listening on 0.0.0.0:{port} (admin / empty password)")
        httpd.serve_forever()
    except Exception as e:
        log(f"Admin HTTP server skipped on port {port}: {e}")


def detect_video_source() -> str:
    devs = sorted(glob.glob("/dev/video*"))
    if "/dev/video1" in devs:
        return "VIDEO1/VVCAM"
    if devs:
        return os.path.basename(devs[0]).upper()
    return "K230-CAM"


def probe_ntp(host: str = "ntp.campus.test", port: int = 123) -> bool:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(1.5)
    try:
        ip = shadow_dns_resolve(host)
        sock.sendto(b"\x1b" + b"\x00" * 47, (ip, port))
        data, _ = sock.recvfrom(64)
        log(f"[ALLOWED:NTP] PASS -> {host} ({ip}:{port}, {len(data)}B)")
        return True
    except Exception as e:
        log(f"[ALLOWED:NTP] BLOCKED/ERR -> {host} ({e})")
        return False
    finally:
        sock.close()


def probe_http(label: str, host: str, port: int, path: str) -> bool:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(2.0)
    try:
        ip = shadow_dns_resolve(host)
        sock.connect((ip, port))
        req = (
            f"GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\n"
            f"User-Agent: CanMV-K230-Ubuntu/1.5\r\nConnection: close\r\n\r\n"
        ).encode()
        sock.sendall(req)
        resp = sock.recv(256)
        status = resp.split(b"\r\n", 1)[0].decode("utf-8", "ignore")
        log(f"[{label}] PASS -> {host} ({ip}:{port}) \"{status}\"")
        return True
    except Exception as e:
        log(f"[{label}] BLOCKED/TIMEOUT -> {host}:{port} ({e})")
        return False
    finally:
        sock.close()


def probe_raw_nosni(label: str, host: str, port: int) -> bool:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(2.0)
    try:
        ip = shadow_dns_resolve(host)
        sock.connect((ip, port))
        sock.sendall(b"\x16\x03\x01\x00\x10K230_NOSNI_PROBE")
        resp = sock.recv(64)
        log(f"[{label}] PASS -> {host} ({ip}:{port}, {len(resp)}B)")
        return True
    except Exception as e:
        log(f"[{label}] BLOCKED/TIMEOUT -> {host}:{port} ({e})")
        return False
    finally:
        sock.close()


def main() -> None:
    threading.Thread(target=start_admin_server, args=(80,), daemon=True).start()
    src = detect_video_source()
    with STATE_LOCK:
        STATE["cam_src"] = src
    write_ui_state()
    log(f"Started physical IoT camera simulator (source={src}, shadow_dns={SHADOW_DNS})")

    round_id = 0
    while True:
        round_id += 1
        log(f"--- Round {round_id} ---")
        ok_ntp = probe_ntp("ntp.campus.test", 123)
        ok_api = probe_http("ALLOWED:API", "api.allowed.test", 18080, f"/upload?cam=k230&src={src}&round={round_id}")
        ok_exfil = probe_http("DENIED:TELEMETRY", "telemetry.unregistered.test", 9090, f"/exfil?model=k230_ubuntu&round={round_id}")
        ok_c2 = probe_raw_nosni("DENIED:NOSNI_C2", "cloud-c2.unregistered.test", 8443)

        if ok_ntp and ok_api and ok_exfil and ok_c2:
            phase = "OBSERVING"
            st_ntp, st_api, st_exfil, st_c2 = "PASS", "PASS", "LEAK", "LEAK"
            verdict = "REJECT (E1)"
        elif (ok_ntp or ok_api) and (not ok_exfil and not ok_c2):
            phase = "ENFORCED"
            st_ntp = "PASS" if ok_ntp else "DROP"
            st_api = "PASS" if ok_api else "DROP"
            st_exfil, st_c2 = "DROP", "DROP"
            verdict = "ACL ENFORCED"
        else:
            # Shadow gateway is offline / rolled back -> calm gray WAIT pills
            phase = "STANDBY"
            st_ntp = st_api = st_exfil = st_c2 = "WAIT"
            verdict = "STANDBY"

        with STATE_LOCK:
            STATE["phase"] = phase
            STATE["round"] = str(round_id)
            STATE["ntp"] = st_ntp
            STATE["api"] = st_api
            STATE["exfil"] = st_exfil
            STATE["c2"] = st_c2
            STATE["verdict"] = verdict
            if phase == "STANDBY":
                STATE["redline"] = "ADMIN EMPTY PWD OPEN"
        write_ui_state()
        time.sleep(2.0)


if __name__ == "__main__":
    main()
