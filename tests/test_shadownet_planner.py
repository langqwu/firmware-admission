from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from src.shadownet.backend import DryRunBackend
from src.shadownet.planner import (
    build_command_plan,
    build_logical_plan,
    render_command_plan,
)
from src.shadownet.scenario import load_scenario

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SCENARIOS = PROJECT_ROOT / "configs" / "scenarios"


def _campus():
    return load_scenario(SCENARIOS / "campus.yaml")


def _enterprise():
    return load_scenario(SCENARIOS / "enterprise.yaml")


def _ids(plan):
    return [command.id for command in plan.commands]


def test_stub_plan_has_full_topology_in_order():
    plan = build_command_plan(_campus(), "run-1")
    ids = _ids(plan)
    topology = [
        "mkdir-pcap",
        "netns-add",
        "veth-add",
        "veth-move",
        "veth-host-addr",
        "veth-host-up",
        "host-sink-addr",
        "ns-loopback",
        "veth-guest-addr",
        "veth-guest-up",
        "ns-default-route",
        "dnsmasq",
    ]
    positions = [ids.index(item) for item in topology]
    assert positions == sorted(positions), positions
    assert ids.index("cert-gen") < ids.index("netns-add")
    assert plan.metadata["mode"] == "stub"
    assert plan.metadata["namespace"].startswith("admission-run-1-")
    assert plan.metadata["host_ip"] == "192.168.0.2"
    assert plan.metadata["guest_ip"] == "192.168.0.1"
    assert plan.metadata["sink_ip"] == "192.168.0.250"


def test_stub_names_are_deterministic_and_bounded():
    first = build_logical_plan(_campus(), "run-1")
    second = build_logical_plan(_campus(), "run-1")
    assert first.namespace == second.namespace
    assert first.host_iface == second.host_iface
    assert len(first.host_iface) <= 15
    assert len(first.guest_iface) <= 15
    digest = hashlib.sha1(b"run-1").hexdigest()
    assert first.host_iface == f"admh{digest[:8]}"
    assert first.namespace == f"admission-run-1-{digest[:6]}"


def test_stub_plan_has_dns_http_nft_capture_and_probes():
    plan = build_command_plan(_campus(), "run-1")
    ids = _ids(plan)
    assert "dnsmasq" in ids
    assert "sink-http-http" in ids
    assert ids[-5:] == [
        "probe-dns-1-api.vendor.example",
        "probe-dns-2-telemetry.thirdparty",
        "probe-sink-ntp-ntp",
        "probe-sink-http-http",
        "probe-sink-https-https",
    ]
    assert ids.index("capture") < ids.index("probe-dns-1-api.vendor.example")
    ready = next(c for c in plan.commands if c.id == "sink-ready")
    assert ids.index("sink-https-https") < ids.index("sink-ready") < ids.index("nft-table")
    addrs = [ready.argv[i + 1] for i, item in enumerate(ready.argv) if item == "--addr"]
    assert addrs == [
        "192.168.0.250:80",
        "192.168.0.251:80",
        "192.168.0.252:80",
        "192.168.0.250:443",
        "192.168.0.251:443",
        "192.168.0.252:443",
    ]
    dnsmasq = next(c for c in plan.commands if c.id == "dnsmasq")
    assert dnsmasq.kind == "background"
    assert "--address=/#/192.168.0.252" in dnsmasq.argv
    assert "--address=/api.vendor.example/192.168.0.250" in dnsmasq.argv
    assert "--address=/telemetry.thirdparty.example/192.168.0.251" in dnsmasq.argv
    capture = next(c for c in plan.commands if c.id == "capture")
    assert capture.kind == "background"
    assert capture.argv[0] == "tcpdump"
    assert capture.artifact.endswith("tcpdump.log")
    assert [c.id for c in plan.commands if c.id.startswith("nft-")] == [
        "nft-table",
        "nft-forward-chain",
        "nft-drop-in",
        "nft-drop-out",
    ]


def test_teardown_renders_lifo_and_is_idempotent():
    plan = build_command_plan(_campus(), "run-1")
    text = plan.render()
    teardown = text.split("# teardown", 1)[1]
    assert teardown.index("td-nft") < teardown.index("td-veth") < teardown.index("td-netns")
    for command in plan.teardown:
        assert command.argv[0] == "sh"
        assert "|| true" in command.argv[-1]


def test_firmae_mode_skips_netns_and_probes():
    plan = build_command_plan(_campus(), "run-1", tap="tap0_0")
    ids = _ids(plan)
    assert plan.metadata["mode"] == "firmae"
    assert plan.metadata["namespace"] is None
    assert "netns-add" not in ids
    assert not any(cid.startswith("veth-") for cid in ids)
    assert "tap-sink-addr" in ids
    assert "tap-up" in ids
    assert not any(cid.startswith("probe-") for cid in ids)
    teardown = plan.render().split("# teardown", 1)[1]
    assert teardown.index("td-nft") < teardown.index("td-sink-addr")
    assert "td-netns" not in teardown


def test_campus_and_enterprise_metadata_differ():
    campus = build_command_plan(_campus(), "run-1").metadata["scenario"]
    enterprise = build_command_plan(_enterprise(), "run-1").metadata["scenario"]
    assert campus["egress_default"] == "allow"
    assert enterprise["egress_default"] == "deny"
    assert len(campus["ingress_rules"]) == 2
    assert len(enterprise["ingress_rules"]) == 1
    assert len(campus["egress_allow"]) == 1
    assert len(enterprise["egress_allow"]) == 2
    assert len(campus["egress_deny"]) == 1
    assert len(enterprise["egress_deny"]) == 2
    assert campus["assurance_min"] == 0.6
    assert enterprise["assurance_min"] == 0.7
    assert len(campus["required_checks"]) == 2
    assert len(enterprise["required_checks"]) == 3


def test_dns_hosts_differ_between_scenarios():
    campus = build_logical_plan(_campus(), "run-1")
    enterprise = build_logical_plan(_enterprise(), "run-1")
    assert campus.dns_hosts == (
        "api.vendor.example",
        "telemetry.thirdparty.example",
    )
    assert enterprise.dns_hosts == (
        "api.vendor.example",
        "telemetry.thirdparty.example",
        "update.vendor.example",
    )
    assert campus.deferred_services == ()
    assert enterprise.deferred_services == ()


def test_plan_contains_https_and_ntp_services():
    plan = build_command_plan(_campus(), "run-1")
    commands = {command.id: command for command in plan.commands}
    assert "sink-https-https" in commands
    assert "sink-ntp-ntp" in commands
    assert "cert-gen" in commands
    https = commands["sink-https-https"]
    assert https.argv[:4] == ("python3", "-m", "src.shadownet.services", "https")
    assert "--cert" in https.argv and https.argv[https.argv.index("--cert") + 1].endswith(
        "certs/cert.pem"
    )
    order = _ids(plan)
    assert order.index("cert-gen") < order.index("sink-https-https")
    assert order.index("sink-ntp-ntp") < order.index("probe-sink-ntp-ntp")


def test_probes_do_not_require_dig():
    plan = build_command_plan(_campus(), "run-1")
    for command in plan.commands:
        assert command.argv[0] != "dig"
    dns_probe = next(c for c in plan.commands if c.id.startswith("probe-dns-1"))
    assert dns_probe.argv[3] == "dns-probe"
    assert dns_probe.namespace is not None


def test_all_scenario_service_kinds_are_handled():
    logical = build_logical_plan(_campus(), "run-1")
    assert logical.deferred_services == ()


def test_invalid_run_id_rejected():
    for bad in ["", "  ", "a/b", "a\\b", "..", "a..b"]:
        with pytest.raises(ValueError):
            build_logical_plan(_campus(), bad)


def test_invalid_tap_rejected():
    for bad in ["", "tap-0-with-a-very-long-name", "tap 0", "tap@0"]:
        with pytest.raises(ValueError):
            build_logical_plan(_campus(), "run-1", tap=bad)


def test_custom_pcap_path_overrides_default():
    logical = build_logical_plan(
        _campus(), "run-1", pcap_path="materials/shadownet/runs/run-1/capture.pcap"
    )
    assert logical.pcap_path == Path(
        "materials/shadownet/runs/run-1/capture.pcap"
    ).as_posix()
    plan = render_command_plan(logical)
    capture = next(c for c in plan.commands if c.id == "capture")
    assert capture.argv[capture.argv.index("-w") + 1] == logical.pcap_path


def test_stub_assigns_sink_ip_to_host():
    """P0-1：host 侧必须持有 sink IP，否则 dnsmasq/http 绑定 192.168.0.250 会失败。"""
    plan = build_command_plan(_campus(), "run-1")
    logical = build_logical_plan(_campus(), "run-1")
    sink = next(c for c in plan.commands if c.id == "host-sink-addr")
    assert sink.argv == (
        "ip",
        "addr",
        "replace",
        "192.168.0.250/24",
        "dev",
        logical.host_iface,
    )
    ids = _ids(plan)
    assert ids.index("veth-host-up") < ids.index("host-sink-addr")
    assert ids.index("host-sink-addr") < ids.index("dnsmasq")
    assert ids.index("host-sink-addr") < ids.index("sink-http-http")


def test_command_args_use_posix_paths():
    """P0-2：命令里不能出现 Windows 反斜杠，否则 WSL 下会被当字面文件名。"""
    plan = build_command_plan(_campus(), "run-1")
    for command in (*plan.commands, *plan.teardown):
        for arg in command.argv:
            assert "\\" not in arg, f"{command.id} 含反斜杠: {arg!r}"
        if command.artifact:
            assert "\\" not in command.artifact, f"{command.id} artifact 含反斜杠"


def test_dry_run_backend_persists_metadata(tmp_path):
    plan = build_command_plan(_enterprise(), "dry-1")
    result = DryRunBackend(tmp_path).run(plan)
    assert result.ok is True
    payload = json.loads((tmp_path / "plan.json").read_text(encoding="utf-8"))
    assert payload["metadata"]["mode"] == "stub"
    assert payload["metadata"]["scenario"]["profile"] == "enterprise_intranet"
    assert payload["metadata"]["scenario"]["egress_default"] == "deny"


def test_dry_run_commands_txt_uses_lf(tmp_path):
    """commands.txt 会被 WSL 直接执行；CRLF 会让 bash 报 `$'\\r': command not found`。"""
    plan = build_command_plan(_enterprise(), "dry-2")
    DryRunBackend(tmp_path).run(plan)
    raw = (tmp_path / "commands.txt").read_bytes()
    assert b"\r" not in raw
    assert b"host-sink-addr" in raw


def test_dry_run_plan_reproducible():
    first = build_command_plan(_campus(), "run-1").render()
    second = build_command_plan(_campus(), "run-1").render()
    assert first == second
