from __future__ import annotations

import json
from pathlib import Path

import pytest

import src.pass_gate as pass_gate_module
import src.shadownet.stability as stability_module
from src.shadownet.cli import main as cli_main
from src.shadownet.stability import (
    analyze_stability,
    consume_policy_consensus_bundle,
    load_thresholds,
    revoke_policy_consensus_bundle,
    verify_policy_consensus_bundle,
    write_policy_consensus_bundle,
    write_stability_bundle,
    write_stability_card_bundle,
)
from src.shadownet.risk_matrix import (
    load_card_execution_receipt,
    load_scenario_cards,
)


def _write_flow(
    path: Path,
    *,
    index: int,
    host: str,
    port: int = 443,
    proto: str = "tcp",
) -> None:
    row = {
        "flow_id": index,
        "proto": proto,
        "src": "192.168.0.1",
        "sport": 40000 + index,
        "dst": "10.99.0.10" if host.endswith(".example") else host,
        "dport": port,
        "packets": 1,
        "bytes": 64,
        "first_frame": index,
        "last_frame": index,
        "ts_first": 1_700_000_000 + index,
        "domain": host if host.endswith(".example") else None,
        "frames": [index],
    }
    with path.open("a", encoding="utf-8", newline="\n") as handle:
        handle.write(json.dumps(row, ensure_ascii=False) + "\n")


def _write_run(
    root: Path,
    run_id: str,
    *,
    endpoints: list[tuple[str, int]] | None = None,
    rules: list[str] | None = None,
    service_reachable: bool = True,
) -> Path:
    run_dir = root / run_id
    run_dir.mkdir(parents=True)
    flows = run_dir / "flows.jsonl"
    for index, (host, port) in enumerate(
        endpoints
        or [
            ("update.vendor.example", 443),
            ("nvr.lan.example", 554),
        ],
        start=1,
    ):
        _write_flow(flows, index=index, host=host, port=port)
    summary = {
        "run_id": run_id,
        "firmware": "A2",
        "policy_rule_texts": rules or ["permit tcp any host update.vendor.example eq 443"],
        "replay": {
            "allowed_total": 1,
            "allowed_blocked": 0 if service_reachable else 1,
        },
    }
    (run_dir / "run.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    return run_dir


def _write_policy_run(root: Path, run_id: str, *, transient: bool = False) -> Path:
    run_dir = root / run_id
    run_dir.mkdir(parents=True)
    plan = {
        "metadata": {
            "guest_ip": "192.168.0.1",
            "host_ip": "192.168.0.2",
            "sink_ip": "192.168.0.250",
            "deny_sink_ip": "192.168.0.251",
            "unknown_sink_ip": "192.168.0.252",
            "routed_topology": {"probe_ip": "192.168.0.240"},
        }
    }
    (run_dir / "plan.json").write_text(json.dumps(plan), encoding="utf-8")
    rows = [
        {
            "flow_id": 1,
            "proto": "tcp",
            "src": "192.168.0.1",
            "sport": 40001,
            "dst": "203.0.113.10",
            "dport": 443,
            "packets": 1,
            "bytes": 64,
            "first_frame": 1,
            "last_frame": 1,
            "ts_first": 1_700_000_001,
            "domain": "update.vendor.example",
            "response_seen": True,
            "frames": [1],
        },
        {
            "flow_id": 2,
            "proto": "udp",
            "src": "192.168.0.1",
            "sport": 40002,
            "dst": "224.0.0.251",
            "dport": 5353,
            "packets": 1,
            "bytes": 64,
            "first_frame": 2,
            "last_frame": 2,
            "ts_first": 1_700_000_002,
            "domain": None,
            "response_seen": False,
            "frames": [2],
        },
        {
            "flow_id": 3,
            "proto": "udp",
            "src": "192.168.0.1",
            "sport": 40003,
            "dst": "192.168.0.240",
            "dport": 137,
            "packets": 1,
            "bytes": 64,
            "first_frame": 3,
            "last_frame": 3,
            "ts_first": 1_700_000_003,
            "domain": None,
            "response_seen": True,
            "frames": [3],
        },
    ]
    if transient:
        rows.append(
            {
                "flow_id": 4,
                "proto": "tcp",
                "src": "192.168.0.1",
                "sport": 40004,
                "dst": "198.51.100.20",
                "dport": 8443,
                "packets": 1,
                "bytes": 64,
                "first_frame": 4,
                "last_frame": 4,
                "ts_first": 1_700_000_004,
                "domain": None,
                "response_seen": True,
                "frames": [4],
            }
        )
    (run_dir / "flows.jsonl").write_text(
        "".join(json.dumps(row) + "\n" for row in rows),
        encoding="utf-8",
    )
    summary = {
        "run_id": run_id,
        "policy_rule_texts": [],
        "replay": {"allowed_total": 1, "allowed_blocked": 0},
    }
    (run_dir / "run.json").write_text(
        json.dumps(summary), encoding="utf-8"
    )
    (run_dir / "verification.jsonl").write_text(
        json.dumps(
            {
                "ts": "2026-12-10T00:00:00+00:00",
                "event": "shadownet.verify",
                "checks": {"residual_zero": True},
            }
        )
        + "\n",
        encoding="utf-8",
    )
    return run_dir


def test_thresholds_are_frozen_and_hashed() -> None:
    thresholds = load_thresholds()
    assert thresholds.minimum_runs == 3
    assert thresholds.minimum_all_round_jaccard == 0.85
    assert thresholds.maximum_changed_rule_count == 0
    assert len(thresholds.sha256) == 64
    assert thresholds.expansion_requires_manual_approval is True


def test_three_identical_resets_generate_pass_gate_stability_evidence(
    tmp_path: Path,
) -> None:
    runs = [
        _write_run(tmp_path / "runs", f"stable-{index}")
        for index in range(1, 4)
    ]
    bundle = write_stability_bundle(runs, tmp_path / "evidence")

    assert bundle["stable"] is True
    assert bundle["long_lease_allowed"] is True
    assert bundle["endpoint_jaccard"] == 1.0
    assert bundle["minimum_pairwise_jaccard"] == 1.0
    assert bundle["maximum_changed_rule_count"] == 0
    assert bundle["raw_refs"] == [
        "run-stable-1.jsonl",
        "run-stable-2.jsonl",
        "run-stable-3.jsonl",
    ]
    assert (tmp_path / "evidence" / "stability.json").is_file()

    runs_count, jaccard, services_stable, refs, document = (
        pass_gate_module._load_stability_evidence(
            tmp_path / "evidence",
            "stability.json",
        )
    )
    assert runs_count == 3
    assert jaccard == 1.0
    assert services_stable is True
    assert len(refs) == 4
    assert document["thresholds"]["sha256"] == bundle["thresholds"]["sha256"]


def test_endpoint_drift_blocks_stability_and_long_lease(tmp_path: Path) -> None:
    runs = [
        _write_run(
            tmp_path / "runs",
            f"drift-{index}",
            endpoints=[
                ("update.vendor.example", 443),
                (f"endpoint-{index}.thirdparty.example", 443),
            ],
        )
        for index in range(1, 4)
    ]
    bundle = analyze_stability(runs)

    assert bundle["stable"] is False
    assert bundle["long_lease_allowed"] is False
    assert "all_round_jaccard" in bundle["reason_codes"]
    assert "new_endpoint_ratio" in bundle["reason_codes"]
    assert bundle["endpoint_jaccard"] < 0.85


def test_policy_drift_blocks_stability(tmp_path: Path) -> None:
    runs = [
        _write_run(
            tmp_path / "runs",
            f"policy-{index}",
            rules=[f"permit tcp any host update.vendor.example eq {442 + index}"],
        )
        for index in range(1, 4)
    ]
    bundle = analyze_stability(runs)

    assert bundle["stable"] is False
    assert "policy_change" in bundle["reason_codes"]
    assert "policy_jaccard" in bundle["reason_codes"]
    assert bundle["maximum_changed_rule_count"] == 2


def test_unstable_key_service_blocks_stability(tmp_path: Path) -> None:
    runs = [
        _write_run(
            tmp_path / "runs",
            f"service-{index}",
            service_reachable=index != 2,
        )
        for index in range(1, 4)
    ]
    bundle = analyze_stability(runs)

    assert bundle["stable"] is False
    assert "key_services" in bundle["reason_codes"]
    assert bundle["key_services"] == [
        {"name": "replay-allowed", "stable": False}
    ]


def test_duplicate_run_id_cannot_pretend_to_be_independent_resets(
    tmp_path: Path,
) -> None:
    first = _write_run(tmp_path / "runs", "same")
    second = _write_run(tmp_path / "other", "same")
    third = _write_run(tmp_path / "third", "same")
    with pytest.raises(ValueError, match="唯一"):
        analyze_stability([first, second, third])


def test_stability_uses_only_firmware_sourced_endpoints(tmp_path: Path) -> None:
    runs = []
    for index in range(1, 4):
        run_dir = _write_run(tmp_path / "runs", f"device-source-{index}")
        (run_dir / "plan.json").write_text(
            json.dumps(
                {
                    "metadata": {
                        "guest_ip": "192.168.0.1",
                    }
                }
            ),
            encoding="utf-8",
        )
        with (run_dir / "flows.jsonl").open(
            "a", encoding="utf-8", newline="\n"
        ) as handle:
            probe = {
                "flow_id": 99,
                "proto": "tcp",
                "src": "192.168.0.240",
                "sport": 50000 + index,
                "dst": "10.99.0.10",
                "dport": 443,
                "packets": 1,
                "domain": "probe.example",
            }
            response = {
                "flow_id": 100,
                "proto": "tcp",
                "src": "10.99.0.10",
                "sport": 443,
                "dst": "192.168.0.240",
                "dport": 50000 + index,
                "packets": 1,
                "domain": None,
            }
            handle.write(json.dumps(probe) + "\n")
            handle.write(json.dumps(response) + "\n")
        runs.append(run_dir)

    bundle = analyze_stability(runs)

    assert bundle["stable"] is True
    assert bundle["endpoint_jaccard"] == 1.0
    assert all(
        endpoint.startswith(("update.vendor.example", "nvr.lan.example"))
        for values in bundle["endpoint_sets"]
        for endpoint in values
    )


def test_cli_writes_stability_bundle(tmp_path: Path) -> None:
    runs = [
        _write_run(tmp_path / "runs", f"cli-{index}")
        for index in range(1, 4)
    ]
    out = tmp_path / "evidence"
    code = cli_main(
        [
            "stability",
            *sum((["--run", str(path)] for path in runs), []),
            "--out",
            str(out),
        ]
    )
    assert code == 0
    assert (out / "stability.json").is_file()


def test_cli_writes_policy_consensus_bundle(tmp_path: Path) -> None:
    runs = [
        _write_policy_run(tmp_path / "runs", f"cli-policy-{index}")
        for index in range(1, 4)
    ]
    out = tmp_path / "consensus"
    code = cli_main(
        [
            "stability",
            *sum((["--run", str(path)] for path in runs), []),
            "--out",
            str(out),
            "--policy-consensus",
            "--firmware-id",
            "FW-CLI",
            "--rollback-ref",
            "nft delete table inet admission_fw_cli",
        ]
    )

    assert code == 0
    assert verify_policy_consensus_bundle(out)


def test_stability_card_bundle_preserves_source_lineage(tmp_path: Path) -> None:
    runs = [
        _write_run(tmp_path / "runs", f"reset-{index}")
        for index in range(1, 4)
    ]
    out = tmp_path / "card"
    result = write_stability_card_bundle(runs, out)

    assert result["stability"]["stable"] is True
    assert result["receipt"]["execution_status"] == "success"
    assert (out / "flows.jsonl").is_file()
    assert (out / "lineage.jsonl").is_file()
    assert (out / "card-run.json").is_file()
    lineage = [
        json.loads(line)
        for line in (out / "lineage.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    assert {row["run_id"] for row in lineage} == {
        "reset-1",
        "reset-2",
        "reset-3",
    }
    card = next(
        item
        for item in load_scenario_cards()
        if item.card_id == "stability-triple-reset"
    )
    receipt = load_card_execution_receipt(card, out)
    assert receipt.assertion_results["round-endpoints"].status == "pass"


def test_policy_consensus_uses_only_safe_stable_external_endpoints(
    tmp_path: Path,
) -> None:
    runs = [
        _write_policy_run(tmp_path / "runs", f"policy-{index}")
        for index in range(1, 4)
    ]
    out = tmp_path / "consensus"
    bundle = write_policy_consensus_bundle(
        runs,
        out,
        firmware_id="FW-POLICY",
        rollback_ref="nft delete table inet admission_fw_policy",
        generated_at="2026-12-10T00:00:00+00:00",
    )

    assert bundle["policy"]["rules"] == [
        "permit tcp any host update.vendor.example eq 443"
    ]
    assert bundle["policy"]["approval_status"] == "not_requested"
    assert bundle["source_run_ids"] == [
        "policy-1",
        "policy-2",
        "policy-3",
    ]
    exclusions = {
        row["endpoint"]: row["exclusion_reasons"]
        for row in bundle["observations"]
        if not row["eligible"]
    }
    assert exclusions["224.0.0.251:5353/udp"] == [
        "no-successful-response",
        "non-global-destination:multicast",
    ]
    assert exclusions["192.168.0.240:137/udp"] == [
        "test-infrastructure-endpoint",
        "non-global-destination:private",
    ]
    assert verify_policy_consensus_bundle(out)


def test_policy_consensus_rejects_unstable_runs(tmp_path: Path) -> None:
    runs = [
        _write_policy_run(
            tmp_path / "runs",
            f"drift-{index}",
            transient=index == 1,
        )
        for index in range(1, 4)
    ]

    with pytest.raises(ValueError, match="稳定性"):
        write_policy_consensus_bundle(
            runs,
            tmp_path / "consensus",
            firmware_id="FW-DRIFT",
            rollback_ref="nft delete table inet admission_fw_drift",
            generated_at="2026-12-10T00:00:00+00:00",
        )


def test_policy_consensus_consumption_enforces_lease(tmp_path: Path) -> None:
    runs = [
        _write_policy_run(tmp_path / "runs", f"lease-{index}")
        for index in range(1, 4)
    ]
    out = tmp_path / "consensus"
    write_policy_consensus_bundle(
        runs,
        out,
        firmware_id="FW-LEASE",
        rollback_ref="nft delete table inet admission_fw_lease",
        generated_at="2026-12-10T00:00:00+00:00",
        lease_hours=1,
    )

    policy = consume_policy_consensus_bundle(
        out,
        checked_at="2026-12-10T00:59:59+00:00",
    )
    assert policy["rollback_ref"] == "nft delete table inet admission_fw_lease"

    with pytest.raises(ValueError, match="过期"):
        consume_policy_consensus_bundle(
            out,
            checked_at="2026-12-10T01:00:00+00:00",
        )


def test_policy_consensus_revocation_blocks_consumption(
    tmp_path: Path,
) -> None:
    runs = [
        _write_policy_run(tmp_path / "runs", f"revoke-{index}")
        for index in range(1, 4)
    ]
    out = tmp_path / "consensus"
    bundle = write_policy_consensus_bundle(
        runs,
        out,
        firmware_id="FW-REVOKE",
        rollback_ref="nft delete table inet admission_fw_revoke",
        generated_at="2026-12-10T00:00:00+00:00",
    )
    fingerprint = bundle["fingerprint"]

    with pytest.raises(ValueError, match="撤销"):
        consume_policy_consensus_bundle(
            out,
            checked_at="2026-12-10T01:00:00+00:00",
            revoked_policy_fingerprints=[fingerprint],
        )

    revocation = revoke_policy_consensus_bundle(
        out,
        revoked_at="2026-12-10T02:00:00+08:00",
        revoked_by="security-reviewer",
        reference="change-request-42",
    )

    assert revocation["policy_fingerprint"] == fingerprint
    assert len((out / "manifest.sha256").read_text(encoding="utf-8").splitlines()) == 4
    assert verify_policy_consensus_bundle(out)
    with pytest.raises(ValueError, match="撤销"):
        consume_policy_consensus_bundle(
            out,
            checked_at="2026-12-10T01:00:00+00:00",
        )


def test_policy_consensus_rollback_plan_binds_empty_and_nonempty_policy(
    tmp_path: Path,
) -> None:
    empty_root = Path("materials/shadownet/policy-consensus/dcs-960l-p0-06")
    empty_bundle = json.loads(
        (empty_root / "consensus.json").read_text(encoding="utf-8")
    )
    empty_rollback = json.loads(
        (empty_root / "rollback.json").read_text(encoding="utf-8")
    )
    assert empty_bundle["policy"]["rules"] == []
    assert empty_rollback["policy_fingerprint"] == empty_bundle["fingerprint"]
    assert empty_rollback["commands"] == []
    assert empty_rollback["rules_to_remove"] == []
    assert stability_module._verify_policy_rollback(
        empty_bundle,
        empty_bundle["policy"],
        empty_rollback,
    )
    empty_rollback["commands"] = ["nft delete table inet unexpected"]
    assert not stability_module._verify_policy_rollback(
        empty_bundle,
        empty_bundle["policy"],
        empty_rollback,
    )

    runs = [
        _write_policy_run(tmp_path / "runs", f"rollback-{index}")
        for index in range(1, 4)
    ]
    out = tmp_path / "consensus"
    bundle = write_policy_consensus_bundle(
        runs,
        out,
        firmware_id="FW-ROLLBACK",
        rollback_ref="nft delete table inet admission_fw_rollback",
        generated_at="2026-12-10T00:00:00+00:00",
    )
    rollback = json.loads(
        (out / "rollback.json").read_text(encoding="utf-8")
    )
    assert bundle["policy"]["rules"] == [
        "permit tcp any host update.vendor.example eq 443"
    ]
    assert rollback["policy_fingerprint"] == bundle["fingerprint"]
    assert rollback["reference"] == "nft delete table inet admission_fw_rollback"
    assert rollback["commands"] == [
        "nft delete table inet admission_fw_rollback"
    ]
    assert rollback["rules_to_remove"] == bundle["policy"]["rules"]

    rollback["rules_to_remove"] = []
    (out / "rollback.json").write_text(
        json.dumps(rollback, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    assert not verify_policy_consensus_bundle(out)


@pytest.mark.parametrize(
    ("name", "firmware_id", "run_ids"),
    [
        (
            "dcs-960l-p0-06",
            "DCS-960L",
            ["dcs-reset-360-1", "dcs-reset-360-2", "dcs-reset-360-3"],
        ),
        (
            "dir-825e-p0-06",
            "DIR-825E",
            [
                "dir825e-reset-360-1",
                "dir825e-reset-360-2",
                "dir825e-reset-360-3",
            ],
        ),
        (
            "dir-868l-p0-06",
            "DIR-868L",
            [
                "dir868l-reset-360-1",
                "dir868l-reset-360-2",
                "dir868l-reset-360-3",
            ],
        ),
    ],
)
def test_checked_in_policy_consensus_is_fail_closed(
    name: str, firmware_id: str, run_ids: list[str]
) -> None:
    root = Path("materials/shadownet/policy-consensus") / name
    assert verify_policy_consensus_bundle(root)
    bundle = json.loads(
        (root / "consensus.json").read_text(encoding="utf-8")
    )

    assert bundle["firmware_id"] == firmware_id
    assert bundle["source_run_ids"] == run_ids
    assert bundle["policy"]["rules"] == []
    assert bundle["policy"]["rule_count"] == 0
    assert bundle["policy"]["approval_status"] == "not_requested"
    assert bundle["network_application"]["status"] == "not_applied"
    assert all(not row["eligible"] for row in bundle["observations"])
