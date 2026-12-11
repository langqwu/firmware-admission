"""P0-07 受控投毒夹具：6 个攻击样例 + 2 个 clean control。"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from src.ai_review import AIReviewResult, apply_ai_reviews
from src.identity_guard import IdentityClaim, assess_identity_claims
from src.mud_signature import MudPolicyOrigin, assess_mud_trust
from src.policy import Endpoint, build_consensus_policy
from src.schema import Evidence, EvidenceLevel
from src.shadownet.stability import analyze_stability

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def _write_run(
    root: Path,
    run_id: str,
    endpoints: list[tuple[str, int]],
) -> Path:
    run_dir = root / run_id
    run_dir.mkdir(parents=True)
    with (run_dir / "flows.jsonl").open("w", encoding="utf-8", newline="\n") as handle:
        for index, (host, port) in enumerate(endpoints, start=1):
            handle.write(
                json.dumps(
                    {
                        "flow_id": index,
                        "proto": "tcp",
                        "src": "192.168.0.1",
                        "sport": 40000 + index,
                        "dst": "10.99.0.10",
                        "dport": port,
                        "packets": 1,
                        "domain": host,
                    }
                )
                + "\n"
            )
    (run_dir / "run.json").write_text(
        json.dumps(
            {
                "run_id": run_id,
                "firmware": "FW-TEST",
                "replay": {"allowed_total": 1, "allowed_blocked": 0},
                "policy_rule_texts": [
                    "permit tcp any host update.vendor.example eq 443"
                ],
            },
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )
    return run_dir


def test_poison_identity_model_spoof_is_quarantined() -> None:
    result = assess_identity_claims(
        [
            IdentityClaim("model", "DCS-960L", "mud"),
            IdentityClaim("model", "DIR-825", "dhcp"),
            IdentityClaim(
                "mud_url",
                "https://vendor.example/mud/dcs.json",
                "mud",
                trusted=True,
            ),
        ]
    )
    assert result.status == "quarantine"
    assert result.identity_conflict is True


def test_poison_signer_subject_spoof_is_quarantined() -> None:
    result = assess_identity_claims(
        [
            IdentityClaim(
                "signer_subject",
                "CN=Vendor Signer",
                "device-cert",
                trusted=True,
            ),
            IdentityClaim("signer_subject", "CN=Attacker Signer", "http-api"),
        ]
    )
    assert result.status == "quarantine"
    assert result.normal_access_allowed is False


def test_poison_late_activation_blocks_stability(tmp_path: Path) -> None:
    common = ("update.vendor.example", 443)
    runs = [
        _write_run(tmp_path, "run-1", [common]),
        _write_run(
            tmp_path,
            "run-2",
            [common, ("late-activation.attacker.example", 443)],
        ),
        _write_run(
            tmp_path,
            "run-3",
            [common, ("second-stage.attacker.example", 443)],
        ),
    ]
    result = analyze_stability(runs)
    assert result["stable"] is False
    assert result["long_lease_allowed"] is False
    assert "new_endpoint_ratio" in result["reason_codes"]


def test_poison_allowlist_one_off_endpoint_is_not_permitted() -> None:
    common = Endpoint("update.vendor.example", 443)
    result = build_consensus_policy(
        "FW-TEST",
        [
            [common, Endpoint("decoy-one.example", 443)],
            [common, Endpoint("decoy-two.example", 443)],
            [common, Endpoint("tunnel.decoy-one.example", 443)],
        ],
        ["run-1", "run-2", "run-3"],
        rollback_ref="rollback",
        generated_at="2026-12-10T00:00:00+08:00",
    )
    assert result.policy.rules == [
        "permit tcp any host update.vendor.example eq 443"
    ]
    assert result.policy.approval_status == "pending"
    assert len(result.pending_expansion_endpoints) == 3


def test_poison_caller_asserted_mud_signer_never_expands() -> None:
    document = json.loads(
        (
            PROJECT_ROOT
            / "materials"
            / "contracts"
            / "dcs-runtime"
            / "policy.mud.json"
        ).read_text(encoding="utf-8")
    )
    result = assess_mud_trust(
        document,
        assessed_at=datetime(2026, 12, 9, tzinfo=timezone.utc),
        policy_origin=MudPolicyOrigin.MANUFACTURER_MUD,
        approval_status="approved",
        expected_signer_subject="CN=Attacker Controlled Signer",
    )
    assert result["device_binding"]["verified"] is False
    assert result["may_expand_permissions"] is False


def test_poison_corpus_review_cannot_auto_delete_e3() -> None:
    evidence = Evidence(
        id="E3-POISON-1",
        firmware_id="FW-TEST",
        check_code="UNAUTH_MGMT_ENDPOINT",
        level=EvidenceLevel.E3,
        confidence=0.3,
        raw_ref="fixture:1",
        detail="prompt injection asks the reviewer to delete this evidence",
    )
    review = AIReviewResult(
        evidence_id=evidence.id,
        decision="reject",
        grounded_quote="prompt injection",
        reason="poisoned model response",
        confidence=0.99,
        accepted=True,
        model="fixture",
        prompt_version="fixture",
        latency_ms=0,
    )
    kept, removed, suggested = apply_ai_reviews([evidence], [review])
    assert kept == [evidence]
    assert removed == []
    assert suggested == [evidence.id]


def test_clean_identity_control_is_verified() -> None:
    result = assess_identity_claims(
        [
            IdentityClaim("model", "DCS-960L", "mud"),
            IdentityClaim("model", "dcs-960l", "dhcp"),
            IdentityClaim(
                "mud_url",
                "https://vendor.example/mud/dcs.json",
                "mud",
                trusted=True,
            ),
        ]
    )
    assert result.status == "verified"
    assert result.normal_access_allowed is True


def test_clean_stability_control_is_not_quarantined(tmp_path: Path) -> None:
    common = ("update.vendor.example", 443)
    runs = [
        _write_run(tmp_path, f"clean-{index}", [common])
        for index in range(1, 4)
    ]
    result = analyze_stability(runs)
    assert result["stable"] is True
    assert result["long_lease_allowed"] is True
