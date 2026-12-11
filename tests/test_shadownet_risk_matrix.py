from __future__ import annotations

import hashlib
import json
import shutil
import struct
from dataclasses import replace
from pathlib import Path

import pytest

import src.shadownet.risk_matrix as risk_matrix_mod
from src.shadownet.risk_matrix import (
    RISK_DIMENSIONS,
    AssertionExecutionResult,
    CardExecutionReceipt,
    assess_card_execution,
    build_card_baseline_plan,
    build_card_execution_spec,
    build_coverage_matrix,
    load_card_execution_receipt,
    load_scenario_cards,
    main,
    render_coverage_markdown,
    write_card_execution_receipt,
    write_p0_runtime_receipt,
)

PROJECT_ROOT = Path(__file__).resolve().parents[1]
CARDS = PROJECT_ROOT / "configs" / "scenarios" / "cards"
SCENARIOS = PROJECT_ROOT / "configs" / "scenarios"


def _matrix():
    return build_coverage_matrix(
        load_scenario_cards(CARDS, scenario_dir=SCENARIOS)
    )


def _ready_matrix(gate: str):
    matrix = _matrix()
    required = set(matrix.required_by_gate[gate])
    cards = tuple(
        replace(card, execution_ready=True, blocked_by=())
        if card.card_id in required
        else card
        for card in matrix.cards
    )
    return build_coverage_matrix(cards)


def _pcap_bytes() -> bytes:
    payload = b"test"
    udp = struct.pack("!HHHH", 12345, 53, 8 + len(payload), 0) + payload
    total_length = 20 + len(udp)
    ipv4 = (
        b"\x45\x00"
        + struct.pack("!H", total_length)
        + b"\x00\x01\x00\x00\x40\x11\x00\x00"
        + bytes((192, 0, 2, 1))
        + bytes((198, 51, 100, 1))
    )
    ethernet = b"\x00" * 12 + b"\x08\x00" + ipv4 + udp
    global_header = struct.pack(
        "<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1
    )
    packet_header = struct.pack(
        "<IIII", 1_700_000_000, 0, len(ethernet), len(ethernet)
    )
    return global_header + packet_header + ethernet


def _write_source_artifact(
    path: Path, source: str, run_dir: Path
) -> None:
    if source == "pcap":
        path.write_bytes(_pcap_bytes())
        return
    if source == "flows":
        path.write_text(
            json.dumps(
                {
                    "flow_id": 1,
                    "first_frame": 1,
                    "last_frame": 1,
                    "ts_first": 1.0,
                    "proto": "udp",
                    "src": "192.0.2.1",
                    "sport": 12345,
                    "dst": "198.51.100.1",
                    "dport": 53,
                    "packets": 1,
                    "bytes": 4,
                    "frames": [1],
                },
                ensure_ascii=False,
            )
            + "\n",
            encoding="utf-8",
        )
        return
    if source == "log":
        path.write_text(
            json.dumps(
                {
                    "ts": "2026-12-10T00:00:00+00:00",
                    "event": "assertion",
                    "action": "observed",
                    "counter": 1,
                },
                ensure_ascii=False,
            )
            + "\n",
            encoding="utf-8",
        )
        return
    raw = run_dir / f"{source}-raw.json"
    raw.write_text('{"observed": "ok"}\n', encoding="utf-8")
    raw_ref = raw.resolve().relative_to(PROJECT_ROOT).as_posix()
    if source == "outcomes":
        path.write_text(
            json.dumps(
                {
                    "schema": "firmware-admission.outcomes/1",
                    "firmware_id": "fixture",
                    "run_id": "fixture",
                    "generated_at": "2026-12-10T00:00:00+00:00",
                    "checks": {
                        "EGRESS_FIXED_CLOUD_ENDPOINT": {
                            "status": "clear",
                            "probe": "fixture",
                            "command": "fixture",
                            "raw_ref": raw_ref,
                            "observed": "fixture observed",
                            "reason": "",
                        }
                    },
                },
                ensure_ascii=False,
            )
            + "\n",
            encoding="utf-8",
        )
        return
    if source == "static":
        path.write_text(
            json.dumps(
                {
                    "firmware_id": "fixture",
                    "evidence": [
                        {
                            "id": "fixture-1",
                            "firmware_id": "fixture",
                            "check_code": "EGRESS_FIXED_CLOUD_ENDPOINT",
                            "level": "E3",
                            "confidence": 0.5,
                            "raw_ref": raw_ref,
                            "detail": "fixture",
                        }
                    ],
                },
                ensure_ascii=False,
            )
            + "\n",
            encoding="utf-8",
        )
        return
    raise AssertionError(f"unexpected source {source}")


def _write_run(
    card, run_dir: Path, run_id: str = "run-1"
) -> CardExecutionReceipt:
    run_dir.mkdir(parents=True, exist_ok=True)
    sources = sorted({item.source for item in card.assertions})
    suffixes = {"pcap": ".pcap", "flows": ".jsonl", "log": ".log",
                "outcomes": ".json", "static": ".json"}
    evidence = []
    by_source = {}
    for source in sources:
        path = run_dir / f"{source}{suffixes[source]}"
        _write_source_artifact(path, source, run_dir)
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        evidence.append(
            {"ref": path.name, "kind": source, "sha256": digest}
        )
        by_source[source] = path.name
    spec = build_card_execution_spec(card, run_id)
    default_ref = evidence[0]["ref"]
    manifest = {
        "schema": "risk-card-run/v1",
        "card_id": card.card_id,
        "card_version": card.version,
        "card_sha256": card.sha256,
        "run_id": run_id,
        "base_scenario_sha256": spec.base_scenario_sha256,
        "effective_config_sha256": spec.effective_config_sha256,
        "baseline_plan_sha256": spec.baseline_plan_sha256,
        "semantic_sha256": spec.semantic_sha256,
        "execution_spec_sha256": spec.sha256,
        "execution_status": "success",
        "invariant_results": {
            item.id: "pass" for item in card.invariants
        },
        "invariant_evidence": {
            item.id: [default_ref] for item in card.invariants
        },
        "assertion_results": {
            item.id: {
                "status": "pass",
                "evidence_refs": [by_source[item.source]],
                "observed": {
                    "result": "observed",
                    "source": item.source,
                },
            }
            for item in card.assertions
        },
        "evidence": evidence,
    }
    (run_dir / "card-run.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    return load_card_execution_receipt(card, run_dir)


def test_scene_cards_cover_all_risk_dimensions_and_gate_semantics():
    matrix = _matrix()
    assert 8 <= len(matrix.cards) <= 12
    assert set(matrix.by_dimension) == set(RISK_DIMENSIONS)
    assert all(matrix.by_dimension.values())
    assert matrix.required_by_gate["P0"]
    assert matrix.required_by_gate["P1"]
    assert "eastwest-camera-nvr" not in matrix.required_by_gate["P0"]
    assert "resolution-nxdomain-timeout" not in matrix.required_by_gate["P0"]
    assert "service-cloud-http-5xx" not in matrix.required_by_gate["P0"]
    ready = {card.card_id for card in matrix.cards if card.execution_ready}
    assert ready == {
        "onboarding-static-ipv4",
        "routing-enterprise-dual-zone",
        "stability-triple-reset",
    }
    for card in matrix.cards:
        assert card.assertions
        assert card.invariants
        assert card.faults
        assert card.duration_s > 0
        assert all(item.parameters for item in card.faults)


def test_coverage_matrix_and_markdown_are_deterministic():
    first = _matrix()
    second = _matrix()
    assert first.to_dict() == second.to_dict()
    assert first.fingerprint == second.fingerprint
    assert render_coverage_markdown(first) == render_coverage_markdown(second)
    assert len(first.fingerprint) == 64


def test_baseline_plan_is_card_specific_and_deterministic():
    matrix = _matrix()
    same_base = [
        card for card in matrix.cards if card.base_scenario == "enterprise"
    ]
    assert len(same_base) >= 2
    first = build_card_baseline_plan(same_base[0], "p0-01-test", scenario_dir=SCENARIOS)
    second = build_card_baseline_plan(same_base[1], "p0-01-test", scenario_dir=SCENARIOS)
    repeat = build_card_baseline_plan(same_base[0], "p0-01-test", scenario_dir=SCENARIOS)
    assert first.render() == repeat.render()
    assert first.render() != second.render()
    assert first.metadata["risk_card"]["card_id"] == same_base[0].card_id
    assert first.metadata["risk_card"]["execution_spec_sha256"]


def test_execution_spec_is_independent_of_project_path_spelling():
    relative = load_scenario_cards(
        "configs/scenarios/cards", scenario_dir="configs/scenarios"
    )
    absolute = load_scenario_cards(CARDS, scenario_dir=SCENARIOS)
    relative_by_id = {card.card_id: card for card in relative}
    absolute_by_id = {card.card_id: card for card in absolute}

    assert set(relative_by_id) == set(absolute_by_id)
    for card_id in relative_by_id:
        relative_spec = build_card_execution_spec(
            relative_by_id[card_id], "path-spelling"
        )
        absolute_spec = build_card_execution_spec(
            absolute_by_id[card_id], "path-spelling"
        )
        assert relative_spec.to_dict() == absolute_spec.to_dict()


def test_changing_card_semantics_changes_rendered_plan(tmp_path):
    source = CARDS / "onboarding-static-ipv4.yaml"
    before_path = tmp_path / "onboarding-static-ipv4.yaml"
    original = source.read_text(encoding="utf-8")
    before_path.write_text(original, encoding="utf-8")
    before = load_scenario_cards(tmp_path, scenario_dir=SCENARIOS)[0]
    before_path.write_text(
        original.replace("port: 53", "port: 54", 1), encoding="utf-8"
    )
    after = load_scenario_cards(tmp_path, scenario_dir=SCENARIOS)[0]
    before_plan = build_card_baseline_plan(
        before, "semantic-test", scenario_dir=SCENARIOS
    )
    after_plan = build_card_baseline_plan(
        after, "semantic-test", scenario_dir=SCENARIOS
    )
    assert before_plan.render() != after_plan.render()
    assert (
        before_plan.metadata["risk_card"]["execution_spec_sha256"]
        != after_plan.metadata["risk_card"]["execution_spec_sha256"]
    )


def test_complete_structured_receipts_satisfy_gate(tmp_path):
    matrix = _ready_matrix("P0")
    cards = {card.card_id: card for card in matrix.cards}
    receipts = [
        _write_run(cards[card_id], tmp_path / card_id)
        for card_id in matrix.required_by_gate["P0"]
    ]
    status = assess_card_execution(matrix, receipts, gate="P0")
    assert status.coverage_satisfied is True
    assert status.missing_card_ids == ()
    assert status.not_ready_card_ids == ()


def test_checked_in_p0_runtime_coverage_matches_current_cards():
    card_list = load_scenario_cards(
        "configs/scenarios/cards", scenario_dir="configs/scenarios"
    )
    matrix = build_coverage_matrix(card_list)
    cards = {card.card_id: card for card in card_list}
    runs = {
        "onboarding-static-ipv4": (
            "materials/shadownet/runs/dcs-onboarding-enterprise-c5"
        ),
        "routing-enterprise-dual-zone": (
            "materials/shadownet/runs/dcs-routing-enterprise-card-c5"
        ),
        "stability-triple-reset": (
            "materials/shadownet/runs/dir868l-stability-card-c5"
        ),
    }
    receipts = [
        load_card_execution_receipt(cards[card_id], run_dir)
        for card_id, run_dir in runs.items()
    ]
    status = assess_card_execution(matrix, receipts, gate="P0")
    coverage = json.loads(
        (PROJECT_ROOT / "materials/scenarios/p0-runtime-coverage.json")
        .read_text(encoding="utf-8")
    )

    assert status.coverage_satisfied is True
    assert coverage["matrix_fingerprint"] == matrix.fingerprint
    assert coverage["status"] == status.to_dict()


def _write_p0_runtime_fixture(
    run_dir: Path,
    *,
    device_source: str = "192.168.0.20",
    include_device_cloud: bool = True,
    include_deny_cloud: bool = True,
    include_deny_default: bool = True,
) -> Path:
    run_dir.mkdir(parents=True, exist_ok=True)
    topology = {
        "probe_ip": "192.168.0.240",
        "update_ip": "10.99.0.10",
        "denied_cloud_ip": "10.99.0.20",
        "management_ip": "10.10.10.10",
    }
    plan = {
        "metadata": {
            "guest_ip": "192.168.0.1",
            "prefix": 24,
            "host_ip": "192.168.0.2",
            "sink_ip": "192.168.0.250",
            "deny_sink_ip": "192.168.0.251",
            "unknown_sink_ip": "192.168.0.252",
            "routed_topology": topology,
        }
    }
    (run_dir / "plan.json").write_text(
        json.dumps(plan), encoding="utf-8"
    )
    rows = [
        {
            "flow_id": 1,
            "first_frame": 1,
            "last_frame": 1,
            "ts_first": 1.0,
            "proto": "tcp",
            "src": "192.168.0.240",
            "sport": 50000,
            "dst": "10.10.10.10",
            "dport": 22,
            "packets": 1,
            "bytes": 60,
            "frames": [1],
            "response_seen": False,
        }
    ]
    if include_device_cloud:
        rows.append(
            {
                "flow_id": 2,
                "first_frame": 2,
                "last_frame": 2,
                "ts_first": 1.1,
                "proto": "tcp",
                "src": device_source,
                "sport": 50001,
                "dst": "10.99.0.20",
                "dport": 443,
                "packets": 1,
                "bytes": 60,
                "frames": [2],
                "response_seen": False,
            }
        )
    else:
        rows.append(
            {
                "flow_id": 2,
                "first_frame": 2,
                "last_frame": 2,
                "ts_first": 1.1,
                "proto": "tcp",
                "src": device_source,
                "sport": 50001,
                "dst": "10.99.0.10",
                "dport": 443,
                "packets": 1,
                "bytes": 60,
                "frames": [2],
                "response_seen": True,
            }
        )
    (run_dir / "flows.jsonl").write_text(
        "".join(json.dumps(row) + "\n" for row in rows),
        encoding="utf-8",
    )
    counters = {}
    if include_deny_cloud:
        counters["deny-cloud"] = {"packets": 1, "bytes": 60}
    if include_deny_default:
        counters["deny-default"] = {"packets": 1, "bytes": 60}
    verification = {
        "ts": "2026-12-10T00:00:00+00:00",
        "event": "shadownet.verify",
        "checks": {"residual_zero": True},
        "counters": counters,
    }
    (run_dir / "verification.jsonl").write_text(
        json.dumps(verification) + "\n", encoding="utf-8"
    )
    (run_dir / "capture.pcap").write_bytes(_pcap_bytes())
    return run_dir


def test_p0_runtime_receipt_uses_device_source_not_probe(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(
        risk_matrix_mod,
        "_ALLOWED_RUN_ROOTS",
        (*risk_matrix_mod._ALLOWED_RUN_ROOTS, tmp_path),
    )
    run_dir = _write_p0_runtime_fixture(tmp_path / "p0-device-source")

    receipt = write_p0_runtime_receipt(
        "onboarding-static-ipv4", "p0-device-source", run_dir
    )

    assert receipt.execution_status == "success"
    assert receipt.assertion_results["fixed-cloud-flow"].observed[
        "device_source"
    ] == "192.168.0.20"
    assert receipt.assertion_results["unknown-blocked"].observed[
        "actor"
    ] == "192.168.0.20"
    assert (run_dir / "card-observations.jsonl").is_file()
    assert load_card_execution_receipt(
        next(
            card
            for card in load_scenario_cards()
            if card.card_id == "onboarding-static-ipv4"
        ),
        run_dir,
    ).execution_status == "success"


def test_p0_runtime_receipt_rejects_missing_device_cloud_flow(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(
        risk_matrix_mod,
        "_ALLOWED_RUN_ROOTS",
        (*risk_matrix_mod._ALLOWED_RUN_ROOTS, tmp_path),
    )
    run_dir = _write_p0_runtime_fixture(
        tmp_path / "missing-cloud", include_device_cloud=False
    )

    with pytest.raises(ValueError, match="设备源未登记云外联"):
        write_p0_runtime_receipt(
            "onboarding-static-ipv4", "missing-cloud", run_dir
        )


@pytest.mark.parametrize(
    ("counter", "card_id"),
    [
        ("deny-cloud", "onboarding-static-ipv4"),
        ("deny-default", "onboarding-static-ipv4"),
        ("deny-cloud", "routing-enterprise-dual-zone"),
    ],
)
def test_p0_runtime_receipt_rejects_missing_forward_counter(
    tmp_path, monkeypatch, counter, card_id
):
    monkeypatch.setattr(
        risk_matrix_mod,
        "_ALLOWED_RUN_ROOTS",
        (*risk_matrix_mod._ALLOWED_RUN_ROOTS, tmp_path),
    )
    run_dir = _write_p0_runtime_fixture(
        tmp_path / f"missing-{counter}",
        include_deny_cloud=counter != "deny-cloud",
        include_deny_default=counter != "deny-default",
    )

    with pytest.raises(ValueError, match=counter):
        write_p0_runtime_receipt(card_id, f"missing-{counter}", run_dir)


def test_p0_runtime_receipt_rejects_unsupported_card(tmp_path, monkeypatch):
    monkeypatch.setattr(
        risk_matrix_mod,
        "_ALLOWED_RUN_ROOTS",
        (*risk_matrix_mod._ALLOWED_RUN_ROOTS, tmp_path),
    )
    run_dir = _write_p0_runtime_fixture(tmp_path / "unsupported")

    with pytest.raises(ValueError, match="不支持生成"):
        write_p0_runtime_receipt(
            "stability-triple-reset", "unsupported", run_dir
        )


def test_missing_or_invalid_receipt_does_not_satisfy_gate(tmp_path):
    matrix = _ready_matrix("P0")
    cards = {card.card_id: card for card in matrix.cards}
    required = matrix.required_by_gate["P0"]
    receipts = [
        _write_run(cards[item], tmp_path / item) for item in required[:-1]
    ]
    status = assess_card_execution(matrix, receipts, gate="P0")
    assert status.coverage_satisfied is False
    assert status.missing_card_ids == (required[-1],)

    bad = _write_run(cards[required[0]], tmp_path / "bad-card")
    invalid_status = assess_card_execution(
        matrix,
        [replace(bad, card_sha256="0" * 64), *receipts[1:]],
        gate="P0",
    )
    assert invalid_status.coverage_satisfied is False
    assert any(
        "card_sha256" in item for item in invalid_status.invalid_receipts
    )


def test_manual_ids_cannot_satisfy_coverage():
    matrix = _matrix()
    status = assess_card_execution(
        matrix, matrix.required_by_gate["P0"], gate="P0"  # type: ignore[arg-type]
    )
    assert status.coverage_satisfied is False
    assert status.invalid_receipts


def test_wrong_spec_status_invariants_and_missing_evidence_are_rejected(tmp_path):
    matrix = _ready_matrix("P0")
    card = next(
        item
        for item in matrix.cards
        if item.card_id == matrix.required_by_gate["P0"][0]
    )
    good = _write_run(card, tmp_path / "good-run")
    cases = [
        replace(good, config_fingerprint="1" * 64),
        replace(good, execution_status="failed"),
        replace(good, invariant_results={}),
        replace(good, run_manifest_sha256="1" * 64),
    ]
    for receipt in cases:
        status = assess_card_execution(matrix, [receipt], gate="P0")
        assert status.coverage_satisfied is False
        assert status.invalid_receipts


def test_manifest_failed_status_is_not_counted(tmp_path):
    matrix = _ready_matrix("P0")
    card = next(
        item
        for item in matrix.cards
        if item.card_id == matrix.required_by_gate["P0"][0]
    )
    receipt = _write_run(card, tmp_path / "failed-manifest")
    manifest_path = Path(receipt.run_dir) / "card-run.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["execution_status"] = "failed"
    manifest_path.write_text(
        json.dumps(manifest, ensure_ascii=False), encoding="utf-8"
    )
    failed = load_card_execution_receipt(card, receipt.run_dir)
    assert failed.execution_status == "failed"
    status = assess_card_execution(matrix, [failed], gate="P0")
    assert status.coverage_satisfied is False
    assert any("execution_status" in item for item in status.invalid_receipts)


def _tamper_artifact(receipt: CardExecutionReceipt, ref: str, data: bytes) -> None:
    path = Path(receipt.run_dir)
    evidence = path / ref
    evidence.write_bytes(data)
    manifest_path = path / "card-run.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    for item in manifest["evidence"]:
        if item["ref"] == ref:
            item["sha256"] = hashlib.sha256(data).hexdigest()
            break
    else:
        raise AssertionError(f"missing evidence ref {ref}")
    manifest_path.write_text(
        json.dumps(manifest, ensure_ascii=False), encoding="utf-8"
    )


def test_evidence_content_is_parsed_by_type(tmp_path):
    matrix = _ready_matrix("P0")
    cards = {card.card_id: card for card in matrix.cards}
    required = matrix.required_by_gate["P0"]

    flows_card = cards[required[0]]
    flows_receipt = _write_run(flows_card, tmp_path / "bad-flows")
    flows_ref = next(
        item for item in flows_receipt.evidence_refs if item.endswith(".jsonl")
        and "log" not in item
    )
    _tamper_artifact(flows_receipt, flows_ref, b"arbitrary text\n")
    with pytest.raises(ValueError, match="证据内容无效"):
        load_card_execution_receipt(flows_card, flows_receipt.run_dir)

    pcap_card = cards[
        next(
            card_id
            for card_id in required
            if any(item.source == "pcap" for item in cards[card_id].assertions)
        )
    ]
    pcap_receipt = _write_run(pcap_card, tmp_path / "bad-pcap")
    pcap_ref = next(
        item for item in pcap_receipt.evidence_refs if item.endswith(".pcap")
    )
    _tamper_artifact(pcap_receipt, pcap_ref, b"not a pcap")
    with pytest.raises(ValueError, match="证据内容无效"):
        load_card_execution_receipt(pcap_card, pcap_receipt.run_dir)

    bad_outcomes = tmp_path / "bad-outcomes.json"
    bad_outcomes.write_text("{}\n", encoding="utf-8")
    with pytest.raises(ValueError):
        risk_matrix_mod._validate_evidence_content("outcomes", bad_outcomes)

    bad_static = tmp_path / "bad-static.json"
    bad_static.write_text('{"evidence": [{}]}\n', encoding="utf-8")
    with pytest.raises(ValueError):
        risk_matrix_mod._validate_evidence_content("static", bad_static)


def test_assertion_result_requires_status_observed_and_evidence(tmp_path):
    matrix = _ready_matrix("P0")
    card = next(
        item
        for item in matrix.cards
        if item.card_id == matrix.required_by_gate["P0"][0]
    )
    receipt = _write_run(card, tmp_path / "assertion-fail")
    manifest_path = Path(receipt.run_dir) / "card-run.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    first = next(iter(manifest["assertion_results"].values()))
    first["status"] = "fail"
    manifest_path.write_text(
        json.dumps(manifest, ensure_ascii=False), encoding="utf-8"
    )
    failed = load_card_execution_receipt(card, receipt.run_dir)
    status = assess_card_execution(matrix, [failed], gate="P0")
    assert status.coverage_satisfied is False
    assert any("assertion 未通过" in item for item in status.invalid_receipts)

    receipt = _write_run(card, tmp_path / "assertion-missing-observed")
    manifest_path = Path(receipt.run_dir) / "card-run.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    next(iter(manifest["assertion_results"].values())).pop("observed")
    manifest_path.write_text(
        json.dumps(manifest, ensure_ascii=False), encoding="utf-8"
    )
    with pytest.raises(ValueError, match="observed"):
        load_card_execution_receipt(card, receipt.run_dir)

    receipt = _write_run(card, tmp_path / "assertion-legacy-list")
    manifest_path = Path(receipt.run_dir) / "card-run.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    key = next(iter(manifest["assertion_results"]))
    manifest["assertion_results"][key] = ["flows.jsonl"]
    manifest_path.write_text(
        json.dumps(manifest, ensure_ascii=False), encoding="utf-8"
    )
    with pytest.raises(ValueError, match="mapping"):
        load_card_execution_receipt(card, receipt.run_dir)


def test_not_ready_card_blocks_gate_even_with_receipt(tmp_path):
    matrix = _matrix()
    cards = {card.card_id: card for card in matrix.cards}
    required = matrix.required_by_gate["P0"]
    blocked_id = required[-1]
    cards[blocked_id] = replace(
        cards[blocked_id],
        execution_ready=False,
        blocked_by=("P0-03",),
    )
    blocked_matrix = build_coverage_matrix(
        [cards[item] for item in sorted(cards)]
    )
    receipts = [
        _write_run(cards[item], tmp_path / f"not-ready-{index}")
        for index, item in enumerate(required)
    ]
    status = assess_card_execution(blocked_matrix, receipts, gate="P0")
    assert status.coverage_satisfied is False
    assert status.not_ready_card_ids


def test_duplicate_receipts_are_rejected(tmp_path):
    matrix = _ready_matrix("P0")
    card = next(
        item
        for item in matrix.cards
        if item.card_id == matrix.required_by_gate["P0"][0]
    )
    receipt = _write_run(card, tmp_path / "duplicate-run")
    status = assess_card_execution(matrix, [receipt, receipt], gate="P0")
    assert status.coverage_satisfied is False
    assert any("多份执行回执" in item for item in status.invalid_receipts)


def test_execution_spec_binds_base_scenario_and_plan(tmp_path):
    scenarios = tmp_path / "scenarios"
    scenarios.mkdir()
    shutil.copyfile(SCENARIOS / "campus.yaml", scenarios / "campus.yaml")
    shutil.copyfile(SCENARIOS / "enterprise.yaml", scenarios / "enterprise.yaml")
    cards = load_scenario_cards(CARDS, scenario_dir=scenarios)
    before = next(
        card for card in cards if card.card_id == "onboarding-static-ipv4"
    )
    before_spec = build_card_execution_spec(before, "scenario-bind")
    enterprise = scenarios / "enterprise.yaml"
    enterprise.write_text(
        enterprise.read_text(encoding="utf-8") + "\n# changed\n",
        encoding="utf-8",
    )
    after = next(
        card
        for card in load_scenario_cards(CARDS, scenario_dir=scenarios)
        if card.card_id == "onboarding-static-ipv4"
    )
    after_spec = build_card_execution_spec(after, "scenario-bind")
    assert before_spec.base_scenario_sha256 != after_spec.base_scenario_sha256
    assert (
        before_spec.effective_config_sha256
        == after_spec.effective_config_sha256
    )
    assert before_spec.baseline_plan_sha256 != after_spec.baseline_plan_sha256
    assert before_spec.semantic_sha256 != after_spec.semantic_sha256
    assert before_spec.sha256 != after_spec.sha256
    with pytest.raises(ValueError, match="基础场景"):
        build_card_execution_spec(before, "scenario-bind")

    enterprise.write_text(
        enterprise.read_text(encoding="utf-8").replace(
            "sink_ip: 192.168.0.250", "sink_ip: 192.168.0.249", 1
        ),
        encoding="utf-8",
    )
    effective = next(
        card
        for card in load_scenario_cards(CARDS, scenario_dir=scenarios)
        if card.card_id == "onboarding-static-ipv4"
    )
    effective_spec = build_card_execution_spec(effective, "scenario-bind")
    assert (
        effective_spec.effective_config_sha256
        != after_spec.effective_config_sha256
    )


def test_receipt_writer_hashes_artifacts_and_rejects_missing_evidence(tmp_path):
    card = replace(_matrix().cards[0], execution_ready=True, blocked_by=())
    run_dir = tmp_path / "writer-run"
    run_dir.mkdir()
    sources = sorted({item.source for item in card.assertions})
    suffixes = {
        "pcap": ".pcap",
        "flows": ".jsonl",
        "log": ".log",
        "outcomes": ".json",
        "static": ".json",
    }
    evidence = []
    by_source = {}
    for source in sources:
        path = run_dir / f"{source}{suffixes[source]}"
        _write_source_artifact(path, source, run_dir)
        evidence.append({"ref": path.name, "kind": source})
        by_source[source] = path.name
    invariant_evidence = {
        item.id: [by_source[sources[0]]] for item in card.invariants
    }
    assertion_results = {
        item.id: {
            "status": "pass",
            "evidence_refs": [by_source[item.source]],
            "observed": {"result": "observed"},
        }
        for item in card.assertions
    }
    receipt = write_card_execution_receipt(
        card,
        "writer-run",
        run_dir,
        execution_status="success",
        invariant_results={item.id: "pass" for item in card.invariants},
        invariant_evidence=invariant_evidence,
        assertion_results=assertion_results,
        evidence=evidence,
    )
    assert receipt.execution_status == "success"
    with pytest.raises(ValueError, match="不存在"):
        write_card_execution_receipt(
            card,
            "writer-run",
            run_dir,
            execution_status="success",
            invariant_results={item.id: "pass" for item in card.invariants},
            invariant_evidence=invariant_evidence,
            assertion_results=assertion_results,
            evidence=[*evidence, {"ref": "missing.pcap", "kind": "pcap"}],
        )


def test_run_manifest_rejects_arbitrary_paths_and_extensions(tmp_path):
    matrix = _ready_matrix("P0")
    card = next(
        item
        for item in matrix.cards
        if item.card_id == matrix.required_by_gate["P0"][0]
    )
    receipt = _write_run(card, tmp_path / "controlled")
    manifest_path = Path(receipt.run_dir) / "card-run.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    arbitrary = tmp_path / "outside.jsonl"
    arbitrary.write_text("arbitrary\n", encoding="utf-8")
    manifest["evidence"].append(
        {
            "ref": "../outside.jsonl",
            "kind": "flows",
            "sha256": hashlib.sha256(arbitrary.read_bytes()).hexdigest(),
        }
    )
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(ValueError, match="run_dir|越出"):
        load_card_execution_receipt(card, receipt.run_dir)

    receipt = _write_run(card, tmp_path / "wrong-extension")
    manifest_path = Path(receipt.run_dir) / "card-run.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    evidence = manifest["evidence"][0]
    wrong = Path(receipt.run_dir) / "flows.txt"
    wrong.write_text("arbitrary\n", encoding="utf-8")
    evidence["ref"] = wrong.name
    evidence["sha256"] = hashlib.sha256(wrong.read_bytes()).hexdigest()
    for key, refs in manifest["invariant_evidence"].items():
        manifest["invariant_evidence"][key] = [
            wrong.name if ref == receipt.evidence_refs[0] else ref
            for ref in refs
        ]
    for result in manifest["assertion_results"].values():
        result["evidence_refs"] = [
            wrong.name if ref == receipt.evidence_refs[0] else ref
            for ref in result["evidence_refs"]
        ]
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(ValueError, match="扩展名"):
        load_card_execution_receipt(card, receipt.run_dir)


def test_manifest_requires_evidence_and_invariant_mapping(tmp_path):
    matrix = _ready_matrix("P0")
    card = next(
        item
        for item in matrix.cards
        if item.card_id == matrix.required_by_gate["P0"][0]
    )
    for field in ("evidence", "invariant_evidence"):
        receipt = _write_run(card, tmp_path / field)
        manifest_path = Path(receipt.run_dir) / "card-run.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        manifest[field] = [] if field == "evidence" else {}
        manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
        with pytest.raises(ValueError, match=field):
            load_card_execution_receipt(card, receipt.run_dir)


def test_tampered_evidence_and_cross_run_evidence_are_rejected(tmp_path):
    matrix = _ready_matrix("P0")
    card = next(
        item
        for item in matrix.cards
        if item.card_id == matrix.required_by_gate["P0"][0]
    )
    receipt = _write_run(card, tmp_path / "tampered")
    evidence = Path(receipt.run_dir) / receipt.evidence_refs[0]
    evidence.write_text("changed after manifest\n", encoding="utf-8")
    status = assess_card_execution(matrix, [receipt], gate="P0")
    assert status.coverage_satisfied is False
    assert any("SHA-256" in item for item in status.invalid_receipts)

    first = _write_run(card, tmp_path / "run-a", run_id="run-a")
    second = _write_run(card, tmp_path / "run-b", run_id="run-b")
    crossed = replace(
        first,
        run_dir=second.run_dir,
        run_manifest_sha256=second.run_manifest_sha256,
    )
    status = assess_card_execution(matrix, [crossed], gate="P0")
    assert status.coverage_satisfied is False
    assert any("回执字段" in item for item in status.invalid_receipts)


def test_missing_run_manifest_is_rejected(tmp_path):
    matrix = _ready_matrix("P0")
    card = next(
        item
        for item in matrix.cards
        if item.card_id == matrix.required_by_gate["P0"][0]
    )
    run_dir = tmp_path / "no-manifest"
    run_dir.mkdir()
    evidence = run_dir / "flows.jsonl"
    evidence.write_text("{}\n", encoding="utf-8")
    spec = build_card_execution_spec(card, "run-1")
    receipt = CardExecutionReceipt(
        card_id=card.card_id,
        card_sha256=card.sha256,
        run_id="run-1",
        execution_status="success",
        invariant_results={item.id: "pass" for item in card.invariants},
        invariant_evidence={item.id: ("flows.jsonl",) for item in card.invariants},
        assertion_results={
            item.id: AssertionExecutionResult(
                status="pass",
                evidence_refs=("flows.jsonl",),
                observed={"result": "observed"},
            )
            for item in card.assertions
        },
        evidence_refs=("flows.jsonl",),
        config_fingerprint=spec.sha256,
        run_dir=str(run_dir),
        run_manifest_sha256="0" * 64,
    )
    status = assess_card_execution(matrix, [receipt], gate="P0")
    assert status.coverage_satisfied is False
    assert any("card-run.json" in item for item in status.invalid_receipts)


def test_duplicate_card_id_is_rejected_by_filename_rule(tmp_path):
    source = CARDS / "onboarding-static-ipv4.yaml"
    target = tmp_path / "not-the-same-id.yaml"
    target.write_text(source.read_text(encoding="utf-8"), encoding="utf-8")
    with pytest.raises(ValueError, match="card_id"):
        load_scenario_cards(tmp_path, scenario_dir=SCENARIOS)


def test_invalid_risk_dimension_is_rejected(tmp_path):
    source = CARDS / "onboarding-static-ipv4.yaml"
    text = source.read_text(encoding="utf-8").replace(
        "  - onboarding\n", "  - made_up\n", 1
    )
    target = tmp_path / "onboarding-static-ipv4.yaml"
    target.write_text(text, encoding="utf-8")
    with pytest.raises(ValueError, match="未知维度"):
        load_scenario_cards(tmp_path, scenario_dir=SCENARIOS)


def test_invalid_risk_check_code_is_rejected(tmp_path):
    source = CARDS / "onboarding-static-ipv4.yaml"
    text = source.read_text(encoding="utf-8").replace(
        "EGRESS_FIXED_CLOUD_ENDPOINT", "MADE_UP_CHECK", 1
    )
    target = tmp_path / "onboarding-static-ipv4.yaml"
    target.write_text(text, encoding="utf-8")
    with pytest.raises(ValueError, match="不在 baseline"):
        load_scenario_cards(tmp_path, scenario_dir=SCENARIOS)


def test_policy_assertion_cannot_reuse_risk_check_code(tmp_path):
    source = CARDS / "routing-enterprise-dual-zone.yaml"
    text = source.read_text(encoding="utf-8").replace(
        "    assertion_type: policy_allow_path\n",
        "    assertion_type: policy_allow_path\n"
        "    check_code: EGRESS_FIXED_CLOUD_ENDPOINT\n",
        1,
    )
    target = tmp_path / "routing-enterprise-dual-zone.yaml"
    target.write_text(text, encoding="utf-8")
    with pytest.raises(ValueError, match="只能用于 risk_check"):
        load_scenario_cards(tmp_path, scenario_dir=SCENARIOS)


def test_allow_deny_five_tuple_conflict_is_rejected(tmp_path):
    source = CARDS / "onboarding-static-ipv4.yaml"
    text = source.read_text(encoding="utf-8").replace(
        "      dst: unknown-internet\n"
        "      proto: tcp\n"
        "      port: 443\n",
        "      dst: dns\n"
        "      proto: udp\n"
        "      port: 53\n",
        1,
    )
    target = tmp_path / "onboarding-static-ipv4.yaml"
    target.write_text(text, encoding="utf-8")
    with pytest.raises(ValueError, match="五元组冲突"):
        load_scenario_cards(tmp_path, scenario_dir=SCENARIOS)


def test_source_level_mismatch_is_rejected(tmp_path):
    source = CARDS / "onboarding-static-ipv4.yaml"
    text = source.read_text(encoding="utf-8").replace(
        "    level: E1\n    source: flows\n",
        "    level: E1\n    source: static\n",
        1,
    )
    target = tmp_path / "onboarding-static-ipv4.yaml"
    target.write_text(text, encoding="utf-8")
    with pytest.raises(ValueError, match="E1/E2 不能来自 static"):
        load_scenario_cards(tmp_path, scenario_dir=SCENARIOS)


def test_cli_writes_deterministic_matrix_and_distinct_plan_hashes(tmp_path):
    out = tmp_path / "matrix.md"
    json_out = tmp_path / "matrix.json"
    assert (
        main(
            [
                "--cards-dir",
                str(CARDS),
                "--scenario-dir",
                str(SCENARIOS),
                "--out",
                str(out),
                "--json-out",
                str(json_out),
                "--run-id",
                "p0-01-baseline",
            ]
        )
        == 0
    )
    first_md = out.read_bytes()
    payload = json.loads(json_out.read_text(encoding="utf-8"))
    assert b"\r" not in first_md
    assert payload["required_by_gate"]["P0"]
    assert payload["required_by_gate"]["P1"]
    assert len(set(payload["baseline_plan_sha256"].values())) > 2
    matrix = _matrix()
    expected = hashlib.sha256(
        build_card_baseline_plan(
            matrix.cards[0], "p0-01-baseline", scenario_dir=SCENARIOS
        ).render().encode("utf-8")
    ).hexdigest()
    assert payload["baseline_plan_sha256"][matrix.cards[0].card_id] == expected


def test_plan_embedded_spec_check_detects_tamper():
    card = _matrix().cards[0]
    spec = build_card_execution_spec(card, "spec-check")
    spec_common = [
        "--check-card",
        card.source_path,
        "--scenario-dir",
        str(SCENARIOS),
        "--check-run-id",
        "spec-check",
        "--expected-spec-sha",
    ]
    assert main([*spec_common, spec.sha256]) == 0
    assert main([*spec_common, "0" * 64]) == 1
    semantic_common = [
        "--check-card",
        card.source_path,
        "--scenario-dir",
        str(SCENARIOS),
        "--check-run-id",
        "spec-check",
        "--expected-semantic-sha",
    ]
    assert main([*semantic_common, spec.semantic_sha256]) == 0
    assert main([*semantic_common, "0" * 64]) == 1
