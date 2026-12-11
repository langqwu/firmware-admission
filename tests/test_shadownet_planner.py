from __future__ import annotations

import hashlib
import json
from dataclasses import replace
from pathlib import Path

import pytest

from src.shadownet.backend import DryRunBackend
from src.shadownet.model import FaultProfile, ServiceFaultProfile, ServiceSpec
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
    assert len(campus["egress_allow"]) == 2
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


def test_eastwest_protocol_services_are_started_and_probed():
    scenario = _enterprise()
    protocol_services = (
        ServiceSpec(
            name="rtsp",
            listen="192.168.0.250",
            port=554,
            proto="tcp",
            kind="rtsp",
        ),
        ServiceSpec(
            name="onvif",
            listen="192.168.0.250",
            port=8000,
            proto="tcp",
            kind="onvif",
        ),
        ServiceSpec(
            name="mqtt",
            listen="192.168.0.250",
            port=1883,
            proto="tcp",
            kind="mqtt",
        ),
    )
    scenario = replace(
        scenario,
        services=(*scenario.services, *protocol_services),
    )
    plan = build_command_plan(scenario, "p1-eastwest")
    commands = {command.id: command for command in plan.commands}

    for kind in ("rtsp", "onvif", "mqtt"):
        assert f"sink-{kind}-{kind}" in commands
        assert f"sink-{kind}-{kind}-deny" in commands
        assert f"sink-{kind}-{kind}-unknown" in commands
        probe = commands[f"probe-sink-{kind}-{kind}"]
        assert probe.argv[3] == f"{kind}-probe"
    ready = commands["sink-ready"]
    addrs = [
        ready.argv[index + 1]
        for index, value in enumerate(ready.argv)
        if value == "--addr"
    ]
    assert "192.168.0.250:554" in addrs
    assert "192.168.0.250:8000" in addrs
    assert "192.168.0.250:1883" in addrs


def test_p1_eastwest_routed_plan_covers_three_protocol_paths():
    scenario = load_scenario(SCENARIOS / "p1-eastwest.yaml")
    plan = build_command_plan(
        scenario,
        "p1-04-routed",
        topology="routed_vlan",
    )
    commands = {command.id: command for command in plan.commands}
    assert commands["sink-rtsp"].argv[3] == "rtsp"
    assert commands["sink-onvif"].argv[3] == "onvif"
    assert commands["sink-mqtt"].argv[3] == "mqtt"
    assert "probe-forward-allow-onvif" in commands
    assert "probe-forward-allow-mqtt" in commands
    assert "probe-forward-deny-rtsp-management" in commands
    assert "probe-forward-deny-onvif-management" in commands
    assert "probe-forward-deny-mqtt-management" in commands
    assert {'"allow-onvif"', '"allow-mqtt"'} <= set(
        commands["nft-allow-onvif"].argv
    ) | set(commands["nft-allow-mqtt"].argv)
    assert '"deny-rtsp-management"' in commands[
        "nft-deny-rtsp-management"
    ].argv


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


def _routed_enterprise_plan():
    return build_command_plan(
        _enterprise(),
        "s04-routed",
        topology="routed_vlan",
        pcap_path="output/S04-retry/s04-routed/capture.pcap",
    )


def test_routed_vlan_plan_builds_isolated_router_and_service_namespaces():
    plan = _routed_enterprise_plan()
    ids = _ids(plan)
    topology = plan.metadata["routed_topology"]

    assert len(ids) == len(set(ids))
    assert len([c.id for c in plan.teardown]) == len(
        {c.id for c in plan.teardown}
    )
    assert plan.metadata["topology"] == "routed_vlan"
    assert topology["vlan_id"] == 100
    assert topology["update_ip"] == "10.99.0.10"
    assert topology["denied_cloud_ip"] == "10.99.0.20"
    assert topology["management_ip"] == "10.10.10.10"
    assert {
        "netns-add-guest",
        "netns-add-router",
        "netns-add-services",
        "netns-add-management",
        "netns-add-nvr",
    } <= set(ids)
    order = [
        "bridge-add",
        "bridge-vlan-filtering",
        "guest-router-veth-router",
        "bridge-add-port",
        "bridge-vlan-add-guest",
        "bridge-vlan-add-self",
        "vlan-interface-add",
        "router-vlan-addr",
        "router-ip-forward",
    ]
    positions = [ids.index(item) for item in order]
    assert positions == sorted(positions)

    bridge = next(c for c in plan.commands if c.id == "bridge-vlan-filtering")
    assert bridge.namespace == topology["router_namespace"]
    assert bridge.argv[-2:] == ("vlan_filtering", "1")
    vlan = next(c for c in plan.commands if c.id == "vlan-interface-add")
    assert vlan.argv[-4:] == ("type", "vlan", "id", "100")
    assert vlan.argv[-1] == "100"
    dnsmasq = next(c for c in plan.commands if c.id == "dnsmasq")
    assert f"--listen-address={plan.metadata['host_ip']}" in dnsmasq.argv
    assert "--log-dhcp" not in dnsmasq.argv
    assert "--address=/#/10.99.0.20" in dnsmasq.argv
    dns_check = next(c for c in plan.commands if c.id == "router-dns-check")
    assert dns_check.argv[dns_check.argv.index("--server") + 1] == (
        plan.metadata["host_ip"]
    )


def test_routed_vlan_policy_is_on_forward_hook_with_distinct_counters():
    plan = _routed_enterprise_plan()
    commands = {command.id: command for command in plan.commands}
    topology = plan.metadata["routed_topology"]

    chain = commands["nft-forward-chain"]
    assert chain.namespace == topology["router_namespace"]
    assert " hook forward " in f" {' '.join(chain.argv)} "
    assert " hook input " not in f" {' '.join(chain.argv)} "
    assert "policy drop" in f" {' '.join(chain.argv)} "

    expected = {
        "nft-allow-update": '"allow-update"',
        "nft-deny-cloud": '"deny-cloud"',
        "nft-deny-management": '"deny-management"',
        "nft-allow-east-west": '"allow-east-west"',
        "nft-deny-default": '"deny-default"',
    }
    for command_id, comment in expected.items():
        argv = commands[command_id].argv
        assert commands[command_id].namespace == topology["router_namespace"]
        assert "forward" in argv
        assert "counter" in argv
        assert comment in argv
    assert "10.99.0.10/32" in commands["nft-allow-update"].argv
    assert "10.99.0.20/32" in commands["nft-deny-cloud"].argv
    assert "10.10.10.10/32" in commands["nft-deny-management"].argv
    assert "10.99.99.10/32" in commands["nft-allow-east-west"].argv
    assert "postrouting" in " ".join(commands["nft-postrouting-chain"].argv)
    assert "masquerade" in commands["nft-masquerade-nvr"].argv
    assert "nft-reset" in commands


def test_routed_vlan_probes_require_allow_deny_and_forward_counters():
    plan = _routed_enterprise_plan()
    ids = _ids(plan)

    assert "probe-forward-allow-update" in ids
    assert "probe-forward-deny-cloud" in ids
    assert "probe-forward-deny-management" in ids
    assert "probe-forward-allow-east-west" in ids
    assert ids.index("nft-deny-default") < ids.index("probe-forward-allow-update")
    assert ids.index("probe-forward-deny-management") < ids.index("forward-counters")
    assert ids.index("probe-forward-allow-east-west") < ids.index("settle-capture")
    assert ids.index("settle-capture") < ids.index("forward-counters")

    counters = next(c for c in plan.commands if c.id == "forward-counters")
    assert counters.namespace == plan.metadata["routed_topology"]["router_namespace"]
    assert counters.argv == (
        "nft",
        "-j",
        "list",
        "table",
        "inet",
        plan.metadata["nft_table"],
    )


def test_routed_vlan_teardown_is_idempotent_and_checks_residuals():
    plan = _routed_enterprise_plan()
    topology = plan.metadata["routed_topology"]
    teardown_ids = [command.id for command in plan.teardown]

    assert teardown_ids == [
        "td-residual-check",
        "td-netns-nvr",
        "td-netns-management",
        "td-netns-services",
        "td-netns-router",
        "td-netns-guest",
        "td-nft",
    ]
    for command in plan.teardown:
        assert command.argv[0] == "sh"
        assert command.argv[-1].endswith("|| true") or command.id == "td-residual-check"
    residual = plan.render().split("# teardown", 1)[1]
    assert residual.index("td-netns-guest") < residual.index("td-residual-check")
    for namespace in (
        topology["namespace"],
        topology["router_namespace"],
        topology["service_namespace"],
        topology["management_namespace"],
        topology["nvr_namespace"],
    ):
        assert namespace in residual
    assert topology["nft_table"] in residual


def test_routed_vlan_requires_management_and_service_segments():
    scenario = _enterprise()
    segments = tuple(
        segment for segment in scenario.segments if segment.id != "mgmt"
    )
    with pytest.raises(ValueError, match="management"):
        build_logical_plan(
            replace(scenario, segments=segments),
            "s04-routed",
            topology="routed_vlan",
        )


def test_unknown_topology_is_rejected():
    with pytest.raises(ValueError, match="topology"):
        build_logical_plan(_enterprise(), "s04-routed", topology="magic")


def test_routed_vlan_can_use_firmae_tap_as_device_ingress():
    plan = build_command_plan(
        _enterprise(),
        "s04-firmae",
        topology="routed_vlan",
        tap="tap2_0",
        capture_s=7,
    )
    commands = {command.id: command for command in plan.commands}
    topology = plan.metadata["routed_topology"]

    assert plan.metadata["mode"] == "firmae"
    assert topology["namespace"] is None
    assert topology["guest_iface"] == "tap2_0"
    assert topology["probe_namespace"] != topology["namespace"]
    assert commands["tap-move-router"].argv[-2:] == (
        "netns",
        topology["router_namespace"],
    )
    assert commands["bridge-add-port"].namespace == topology["router_namespace"]
    assert commands["probe-router-veth"].argv[3] == topology["probe_iface"]
    assert commands["probe-vlan-addr"].namespace == topology["probe_namespace"]
    assert commands["probe-forward-allow-update"].namespace == (
        topology["probe_namespace"]
    )
    assert commands["device-capture-window"].argv == ("sleep", "7")
    assert "td-tap-restore" in {command.id for command in plan.teardown}


def test_routed_tap_requires_https_rules_like_stub_mode():
    scenario = _enterprise()
    scenario = replace(
        scenario,
        egress_allow=tuple(
            rule for rule in scenario.egress_allow if rule.port != 443
        ),
    )
    with pytest.raises(ValueError, match="HTTPS"):
        build_logical_plan(
            scenario,
            "s04-firmae",
            topology="routed_vlan",
            tap="tap2_0",
        )


def test_routed_plan_can_disable_dhcp_for_static_ipv4():
    plan = build_command_plan(
        _enterprise(),
        "s04-static",
        topology="routed_vlan",
        dhcp=False,
    )
    dnsmasq = next(
        command for command in plan.commands if command.id == "dnsmasq"
    )
    assert not any(arg.startswith("--dhcp-") for arg in dnsmasq.argv)
    assert any(arg.startswith("--address=/") for arg in dnsmasq.argv)


def test_routed_tap_can_decapsulate_firmware_vlan_inside_router():
    plan = build_command_plan(
        _enterprise(),
        "dir-vlan",
        topology="routed_vlan",
        tap="tap4_0",
        firmware_vlan=2,
    )
    commands = {command.id: command for command in plan.commands}
    topology = plan.metadata["routed_topology"]

    assert topology["guest_iface"] == "tap4_0"
    assert topology["firmware_vlan"] == 2
    assert topology["router_guest_iface"] == topology["firmware_vlan_iface"]
    assert topology["firmware_vlan_iface"] == "tap4_0.2"
    assert commands["tap-move-router"].argv[3] == "tap4_0"
    assert commands["firmware-vlan-move-router"].argv[-2:] == (
        "netns",
        topology["router_namespace"],
    )
    assert commands["bridge-add-port"].argv[3] == topology["firmware_vlan_iface"]
    restore = next(
        command for command in plan.teardown if command.id == "td-tap-restore"
    )
    assert "tap4_0.2 netns 1" in restore.argv[2]


def test_firmware_vlan_requires_tap_mode():
    with pytest.raises(ValueError, match="tap"):
        build_logical_plan(
            _enterprise(),
            "bad-vlan",
            topology="routed_vlan",
            firmware_vlan=2,
        )


@pytest.mark.parametrize(
    ("spec", "message"),
    [
        ("unknown:value", "fault profile"),
        ("dns-wrong-a:update.vendor.example:not-an-ip", "IPv4"),
        ("dns-rebind:update.vendor.example:192.0.2.1,192.0.2.1", "不能相同"),
        ("ntp-offset:0", "非零"),
        ("ntp-sync:", "不接受参数"),
        ("wan-down-up:0", "1..3600"),
        ("dns-nxdomain:", "格式"),
    ],
)
def test_fault_profile_parser_rejects_invalid_inputs(spec: str, message: str):
    with pytest.raises(ValueError, match=message):
        FaultProfile.parse(spec)


def test_dns_fault_replaces_normal_dns_and_probe():
    plan = build_command_plan(
        _campus(),
        "p1-dns-nxdomain",
        fault_profile="dns-nxdomain:update.vendor.example",
    )
    ids = _ids(plan)
    assert "dnsmasq" not in ids
    fault = next(command for command in plan.commands if command.id == "dns-fault")
    assert fault.kind == "background"
    assert "update.vendor.example=nxdomain" in fault.argv
    assert "fault-check" in ids
    assert not any(command_id.startswith("probe-dns-") for command_id in ids)
    check = next(
        command for command in plan.commands if command.id == "fault-check"
    )
    assert check.argv[check.argv.index("--kind") + 1] == "dns-nxdomain"
    assert check.argv[check.argv.index("--name") + 1] == "update.vendor.example"
    assert plan.metadata["fault_profile"]["kind"] == "dns-nxdomain"


def test_ntp_fault_sets_mode_and_replaces_normal_ntp_probe():
    plan = build_command_plan(
        _campus(),
        "p1-ntp-offset",
        fault_profile="ntp-offset:31536000",
    )
    ids = _ids(plan)
    service = next(
        command for command in plan.commands if command.id == "sink-ntp-ntp"
    )
    assert service.argv[service.argv.index("--mode") + 1] == "offset"
    assert service.argv[service.argv.index("--offset-s") + 1] == "31536000.0"
    assert "probe-sink-ntp-ntp" not in ids
    check = next(
        command for command in plan.commands if command.id == "fault-check"
    )
    assert check.argv[check.argv.index("--kind") + 1] == "ntp-offset"
    assert check.argv[check.argv.index("--offset-s") + 1] == "31536000.0"


def test_routed_dns_fault_uses_controlled_dns_service_and_check():
    plan = build_command_plan(
        _enterprise(),
        "p1-routed-dns-rebind",
        topology="routed_vlan",
        fault_profile=(
            "dns-rebind:update.vendor.example:"
            "192.168.0.250,203.0.113.250"
        ),
    )
    commands = {command.id: command for command in plan.commands}
    assert "dnsmasq" not in commands
    assert "router-dns-check" not in commands
    assert commands["dns-fault"].namespace == plan.metadata["routed_topology"][
        "router_namespace"
    ]
    check = commands["fault-check"]
    assert "--rebind-address" in check.argv
    assert check.namespace == plan.metadata["routed_topology"]["probe_namespace"]


def test_routed_wan_fault_is_ordered_during_device_window():
    plan = build_command_plan(
        _enterprise(),
        "p1-routed-wan",
        topology="routed_vlan",
        capture_s=7,
        fault_profile="wan-down-up:10",
    )
    ids = _ids(plan)
    assert ids.index("probe-forward-allow-update") < ids.index("fault-wan-down")
    assert ids.index("fault-wan-down") < ids.index("fault-wan-disconnected")
    assert ids.index("fault-wan-disconnected") < ids.index("fault-wan-up")
    assert ids.index("fault-wan-up") < ids.index("device-capture-window")
    commands = {command.id: command for command in plan.commands}
    router = plan.metadata["routed_topology"]["router_namespace"]
    assert commands["fault-wan-down"].namespace == router
    assert commands["fault-wan-disconnected"].argv == ("sleep", "10")
    assert commands["fault-wan-up"].namespace == router


def test_wan_fault_requires_routed_topology_and_profiles_change_plan_payload():
    with pytest.raises(ValueError, match="routed_vlan"):
        build_command_plan(
            _campus(),
            "p1-wan-stub",
            fault_profile="wan-down-up:10",
        )
    plans = [
        build_command_plan(
            _campus(),
            "p1-plan-hash",
            fault_profile=profile,
        )
        for profile in (
            None,
            "dns-nxdomain:update.vendor.example",
            "dns-timeout:update.vendor.example",
            "ntp-sync",
        )
    ]
    payloads = {
        hashlib.sha256(
            json.dumps(plan.to_dict(), ensure_ascii=False, sort_keys=True).encode(
                "utf-8"
            )
        ).hexdigest()
        for plan in plans
    }
    assert len(payloads) == len(plans)


@pytest.mark.parametrize(
    ("spec", "message"),
    [
        ("unknown", "service fault"),
        ("https-status:200", "400..599"),
        ("https-status:503:extra", "格式"),
        ("tls-reset:extra", "不接受参数"),
    ],
)
def test_service_fault_parser_rejects_invalid_inputs(spec: str, message: str):
    with pytest.raises(ValueError, match=message):
        ServiceFaultProfile.parse(spec)


def test_service_status_fault_changes_only_allowed_update_endpoint():
    plan = build_command_plan(
        _campus(),
        "p1-service-503",
        service_fault="https-status:503",
    )
    commands = {command.id: command for command in plan.commands}
    assert "--status" in commands["sink-https-https"].argv
    assert "503" in commands["sink-https-https"].argv
    assert "--status" not in commands["sink-https-https-deny"].argv
    check = commands["service-fault-check"]
    assert check.argv[check.argv.index("--kind") + 1] == "https-status"
    assert check.argv[check.argv.index("--status") + 1] == "503"
    assert plan.metadata["service_fault"]["status"] == 503


def test_tls_certificate_fault_generates_wrong_hostname_certificate():
    plan = build_command_plan(
        _campus(),
        "p1-service-cert",
        service_fault="tls-cert-invalid",
    )
    commands = {command.id: command for command in plan.commands}
    cert = commands["cert-gen"]
    assert cert.argv[cert.argv.index("--hosts") + 1] == (
        "wrong-host.shadownet.invalid"
    )
    check = commands["service-fault-check"]
    assert "--cert" in check.argv
    assert plan.metadata["service_fault"]["kind"] == "tls-cert-invalid"


def test_expired_certificate_fault_sets_controlled_validity_window():
    plan = build_command_plan(
        _campus(),
        "p1-service-cert-expired",
        service_fault="tls-cert-expired",
    )
    commands = {command.id: command for command in plan.commands}
    cert = commands["cert-gen"]
    assert cert.argv[cert.argv.index("--not-before") + 1] == "20200101000000Z"
    assert cert.argv[cert.argv.index("--not-after") + 1] == "20200102000000Z"
    assert "--cert" in commands["service-fault-check"].argv


def test_service_reset_and_malformed_replace_normal_endpoint():
    reset = build_command_plan(
        _campus(),
        "p1-service-reset",
        service_fault="tls-reset",
    )
    reset_service = next(
        command for command in reset.commands if command.id == "sink-https-https"
    )
    assert reset_service.argv[reset_service.argv.index("--mode") + 1] == "reset"

    malformed = build_command_plan(
        _campus(),
        "p1-service-malformed",
        service_fault="http-malformed",
    )
    malformed_service = next(
        command for command in malformed.commands if command.id == "sink-http-http"
    )
    assert malformed_service.argv[
        malformed_service.argv.index("--mode") + 1
    ] == "malformed"


def test_unreachable_service_is_not_started_or_awaited():
    plan = build_command_plan(
        _enterprise(),
        "p1-service-unreachable",
        topology="routed_vlan",
        service_fault="https-unreachable",
    )
    commands = {command.id: command for command in plan.commands}
    assert "sink-https-update" not in commands
    ready = commands["routed-services-ready"]
    addrs = [ready.argv[i + 1] for i, item in enumerate(ready.argv) if item == "--addr"]
    assert addrs == ["10.99.0.20:443"]


def test_service_and_dns_faults_cannot_be_combined():
    with pytest.raises(ValueError, match="不能.*混用"):
        build_command_plan(
            _campus(),
            "p1-mixed-fault",
            fault_profile="dns-nxdomain:update.vendor.example",
            service_fault="https-status:503",
        )
