from __future__ import annotations

import json
import threading
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from src.probe_runner import (
    NegativeProbeConfig,
    analyze_egress,
    run_http_probes,
    run_probe_suite,
    run_service_probe,
    run_static_secret_probe,
)


class _ErrorPageHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        body = b"<html><body>error404 page not found</body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args) -> None:
        return


class _MarkerHandler(_ErrorPageHandler):
    def do_GET(self) -> None:
        if "diag=" in self.path:
            body = b"ADMISSION_NEGATIVE_PROBE_7F3C"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        super().do_GET()


class _LoginFailureHandler(_ErrorPageHandler):
    def do_GET(self) -> None:
        body = (
            b"<html><body><form method='post' action='/login'>"
            b"<input name='user'><input type='password' name='pass'>"
            b"</form></body></html>"
        )
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:
        body = b"login failed"
        self.send_response(401)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def _server(handler):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server


def _config(port: int) -> NegativeProbeConfig:
    return replace(
        NegativeProbeConfig(),
        timeout_s=0.5,
        login_paths=("/",),
        management_paths=("/", "/HNAP1/"),
        command_paths=("/setup.cgi",),
        disclosure_paths=("/config.xml",),
        service_ports=(("probe", port),),
    )


def test_http_error_template_produces_auditable_clear(tmp_path: Path) -> None:
    server = _server(_LoginFailureHandler)
    try:
        base = f"http://127.0.0.1:{server.server_port}"
        result = run_http_probes(
            base,
            _config(server.server_port),
            tmp_path,
            base_dir=tmp_path,
            command="python -m src.probe_runner all",
        )
    finally:
        server.shutdown()

    assert {item.status for item in result.outcomes} == {"clear"}
    assert all(item.raw_ref for item in result.outcomes)
    assert all((tmp_path / item.raw_ref).is_file() for item in result.outcomes)


def test_missing_login_form_is_not_tested_not_clear(tmp_path: Path) -> None:
    server = _server(_ErrorPageHandler)
    try:
        base = f"http://127.0.0.1:{server.server_port}"
        result = run_http_probes(
            base,
            _config(server.server_port),
            tmp_path,
            base_dir=tmp_path,
            command="python -m src.probe_runner all",
        )
    finally:
        server.shutdown()

    credential = next(
        item for item in result.outcomes if item.check_code == "CRED_DEFAULT_ADMIN_WEB"
    )
    assert credential.status == "not_tested"
    assert "未发现可提交口令的登录表单" in credential.reason


def test_command_marker_is_found_and_creates_e1(tmp_path: Path) -> None:
    server = _server(_MarkerHandler)
    try:
        base = f"http://127.0.0.1:{server.server_port}"
        result = run_http_probes(
            base,
            _config(server.server_port),
            tmp_path,
            base_dir=tmp_path,
            command="python -m src.probe_runner all",
        )
    finally:
        server.shutdown()

    outcome = next(item for item in result.outcomes if item.check_code == "UNAUTH_COMMAND_EXEC")
    evidence = next(item for item in result.evidence if item.check_code == "UNAUTH_COMMAND_EXEC")
    assert outcome.status == "found"
    assert evidence.level.value == "E1"


def test_service_probe_only_clears_when_all_ports_refuse(
    tmp_path: Path, monkeypatch
) -> None:
    def refuse(*_args, **_kwargs):
        raise ConnectionRefusedError

    monkeypatch.setattr("src.probe_runner.socket.create_connection", refuse)
    outcome = run_service_probe(
        "127.0.0.1",
        _config(1),
        tmp_path / "services.json",
        base_dir=tmp_path,
        command="python -m src.probe_runner all",
    )

    assert outcome.status == "clear"


def test_static_secret_probe_writes_scan_artifact(tmp_path: Path) -> None:
    rootfs = tmp_path / "rootfs"
    (rootfs / "etc").mkdir(parents=True)
    (rootfs / "etc" / "passwd").write_text(
        "root:x:0:0:root:/root:/sbin/nologin\n", encoding="utf-8"
    )
    result = run_static_secret_probe(
        rootfs,
        "FW1",
        tmp_path / "static.json",
        base_dir=tmp_path,
        command="python -m src.probe_runner all",
    )

    assert result.outcomes[0].status == "clear"
    assert (tmp_path / result.outcomes[0].raw_ref).is_file()


def test_static_cloud_endpoint_candidate_is_found_and_carried_to_evidence(
    tmp_path: Path,
) -> None:
    rootfs = tmp_path / "rootfs"
    (rootfs / "etc").mkdir(parents=True)
    (rootfs / "etc" / "cloud.cfg").write_text(
        "server=https://cloud.vendor.example/api\n", encoding="utf-8"
    )

    result = run_static_secret_probe(
        rootfs,
        "FW1",
        tmp_path / "static.json",
        base_dir=tmp_path,
        command="python -m src.probe_runner all",
    )

    statuses = {item.check_code: item.status for item in result.outcomes}
    assert statuses["EGRESS_FIXED_CLOUD_ENDPOINT"] == "found"
    assert any(
        item.check_code == "EGRESS_FIXED_CLOUD_ENDPOINT" for item in result.evidence
    )


def test_egress_requires_healthy_wan_instrumentation(tmp_path: Path) -> None:
    flows = tmp_path / "flows.jsonl"
    flows.write_text("", encoding="utf-8")
    meta = tmp_path / "capture.json"
    meta.write_text(
        json.dumps({"wan_attached": False, "capture_health": "ok", "duration_s": 60}),
        encoding="utf-8",
    )

    result = analyze_egress(
        flows,
        meta,
        tmp_path / "egress.json",
        allowed_hosts=[],
        base_dir=tmp_path,
        command="python -m src.probe_runner all",
    )

    assert {item.status for item in result.outcomes} == {"not_tested"}


def test_egress_unknown_host_is_found(tmp_path: Path) -> None:
    flow = {
        "flow_id": 1,
        "proto": "tcp",
        "dport": 80,
        "domain": "unknown.example",
        "http_method": "GET",
    }
    flows = tmp_path / "flows.jsonl"
    flows.write_text(json.dumps(flow) + "\n", encoding="utf-8")
    pcap = tmp_path / "wan.pcap"
    pcap.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 24)
    text = tmp_path / "wan.txt"
    text.write_text("2026-12-08 12:00:00 packet\n", encoding="utf-8")
    bridge = tmp_path / "bridge.json"
    bridge.write_text("{}", encoding="utf-8")
    meta = tmp_path / "capture.json"
    meta.write_text(
        json.dumps(
            {
                "wan_attached": True,
                "capture_health": "ok",
                "duration_s": 60,
                "packet_count": 2,
                "frames_from_device": 1,
                "frames_to_device": 1,
                "device_mac_counts": {"ee:ee:ee:ee:ee:e0": 1},
                "bridge_summary": "bridge.json",
                "capture_artifact": "wan.pcap",
                "capture_text_artifact": "wan.txt",
            }
        ),
        encoding="utf-8",
    )

    result = analyze_egress(
        flows,
        meta,
        tmp_path / "egress.json",
        allowed_hosts=[],
        base_dir=tmp_path,
        command="python -m src.probe_runner all",
    )
    statuses = {item.check_code: item.status for item in result.outcomes}

    assert statuses["EGRESS_PLAINTEXT_CHANNEL"] == "found"
    assert statuses["EGRESS_UNREGISTERED_THIRD_PARTY"] == "found"


def test_egress_requires_observed_device_frames(tmp_path: Path) -> None:
    flows = tmp_path / "flows.jsonl"
    flows.write_text("", encoding="utf-8")
    pcap = tmp_path / "wan.pcap"
    pcap.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 24)
    text = tmp_path / "wan.txt"
    text.write_text("2026-12-08 12:00:00 packet\n", encoding="utf-8")
    bridge = tmp_path / "bridge.json"
    bridge.write_text("{}", encoding="utf-8")
    meta = tmp_path / "capture.json"
    meta.write_text(
        json.dumps(
            {
                "wan_attached": True,
                "capture_health": "ok",
                "duration_s": 60,
                "packet_count": 1,
                "frames_from_device": 0,
                "frames_to_device": 1,
                "device_mac_counts": {},
                "bridge_summary": "bridge.json",
                "capture_artifact": "wan.pcap",
                "capture_text_artifact": "wan.txt",
            }
        ),
        encoding="utf-8",
    )

    result = analyze_egress(
        flows,
        meta,
        tmp_path / "egress.json",
        allowed_hosts=[],
        base_dir=tmp_path,
        command="python -m src.probe_runner all",
    )

    assert {item.status for item in result.outcomes} == {"not_tested"}


def test_missing_inputs_never_become_clear(tmp_path: Path) -> None:
    result = run_probe_suite(
        firmware_id="FW1",
        run_id="RUN1",
        generated_at="2026-12-08T12:00:00+08:00",
        out_dir=tmp_path,
        config=NegativeProbeConfig(),
        base_dir=tmp_path,
    )

    assert len(result.outcomes) == 9
    assert {item.status for item in result.outcomes} == {"not_tested"}
