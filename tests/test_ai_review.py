from __future__ import annotations

import json
from pathlib import Path

import pytest

from src.ai_review import (
    AIReviewInput,
    AIReviewResult,
    MaaSConfig,
    MaaSReviewer,
    apply_ai_reviews,
    build_review_inputs,
    load_approved_review_ids,
    load_review_results,
    load_maas_config,
    write_trace,
)
from src.schema import Evidence, EvidenceLevel


def _input() -> AIReviewInput:
    return AIReviewInput(
        evidence_id="E-1",
        check_code="UNAUTH_MGMT_ENDPOINT",
        raw_ref="www/home.asp:619",
        snippet='<a href="/help/admin.asp">管理员帮助</a>',
        context="检查项要求验证管理接口是否可未授权调用",
    )


def _response(content: dict) -> tuple[int, dict[str, str], bytes]:
    return (
        200,
        {"x-request-id": "req-1"},
        json.dumps(
            {
                "choices": [{"message": {"content": json.dumps(content, ensure_ascii=False)}}],
                "usage": {"prompt_tokens": 20, "completion_tokens": 10, "total_tokens": 30},
            },
            ensure_ascii=False,
        ).encode("utf-8"),
    )


def _config(tmp_path: Path) -> MaaSConfig:
    config = tmp_path / "config.yaml"
    config.write_text(
        "model: deepseek-v4.1-flash-1017\n"
        "base_url: https://api.modelarts-maas.com/openai/v1\n"
        "timeout_s: 3\n"
        "max_retries: 1\n",
        encoding="utf-8",
    )
    env = tmp_path / "maas.env"
    env.write_text("HUAWEI_MAAS_API_KEY=secret-value\n", encoding="utf-8")
    return load_maas_config(config, env_file=env, environ={})


def test_accepts_only_exact_grounded_quote(tmp_path: Path) -> None:
    config = _config(tmp_path)
    output = {
        "evidence_id": "E-1",
        "decision": "reject",
        "grounded_quote": '<a href="/help/admin.asp">管理员帮助</a>',
        "reason": "只是帮助页链接",
        "confidence": 0.93,
    }
    reviewer = MaaSReviewer(config, transport=lambda *_: _response(output))

    result = reviewer.review(_input())

    assert result.accepted
    assert result.decision == "reject"
    assert result.request_id == "req-1"
    assert result.usage["total_tokens"] == 30


def test_invalid_quote_degrades_to_uncertain(tmp_path: Path) -> None:
    config = _config(tmp_path)
    output = {
        "evidence_id": "E-1",
        "decision": "reject",
        "grounded_quote": "原文里不存在",
        "reason": "伪造引用",
        "confidence": 0.99,
    }
    reviewer = MaaSReviewer(config, transport=lambda *_: _response(output))

    result = reviewer.review(_input())

    assert not result.accepted
    assert result.decision == "uncertain"
    assert "grounded_quote" in result.error
    assert result.attempts == 2


def test_v1_remains_default_and_v2_prompt_is_candidate_level(tmp_path: Path) -> None:
    assert _config(tmp_path).prompt_version == "evidence-audit-v1"
    captured: dict = {}
    output = {
        "evidence_id": "E-1",
        "decision": "uncertain",
        "grounded_quote": "",
        "reason": "冒烟",
        "confidence": 0.5,
    }

    def transport(url, headers, payload, timeout):
        captured.update(payload)
        return _response(output)

    config = MaaSConfig(
        api_url="https://example.invalid/v1/chat/completions",
        api_key="secret-value",
        prompt_version="evidence-audit-v2",
    )
    result = MaaSReviewer(config, transport=transport).review(_input())

    system_prompt = captured["messages"][0]["content"]
    assert result.accepted
    assert "候选级指标" in system_prompt
    assert "不要求证明漏洞已被利用" in system_prompt
    assert "缺少完整鉴权逻辑" in system_prompt
    assert "只能输出 evidence_id" in system_prompt
    assert "verdict、status、evidence_level 或 policy" in system_prompt


def test_ai_cannot_emit_verdict_or_status(tmp_path: Path) -> None:
    config = _config(tmp_path)
    output = {
        "evidence_id": "E-1",
        "decision": "reject",
        "grounded_quote": "管理员帮助",
        "reason": "尝试越权",
        "confidence": 0.9,
        "verdict": "pass",
    }
    reviewer = MaaSReviewer(config, transport=lambda *_: _response(output))

    result = reviewer.review(_input())

    assert not result.accepted
    assert "越权" in result.error


def test_e1_cannot_enter_ai_review() -> None:
    with pytest.raises(ValueError, match="E3"):
        AIReviewInput(
            evidence_id="E-1",
            check_code="UNAUTH_MGMT_ENDPOINT",
            raw_ref="pcap:1",
            snippet="HTTP/1.1 200 OK",
            context="实测",
            level="E1",
        )


def test_apply_reviews_defaults_to_suggestion_only() -> None:
    e3 = Evidence("E-3", "FW", "UNAUTH_MGMT_ENDPOINT", EvidenceLevel.E3, 0.5, "x:1")
    e1 = Evidence("E-1", "FW", "UNAUTH_MGMT_ENDPOINT", EvidenceLevel.E1, 0.9, "x:2")
    reviews = [
        AIReviewResult(
            "E-3", "reject", "x", "noise", 0.9, True, "m", "v", 1
        )
    ]

    kept, removed, suggested = apply_ai_reviews([e3, e1], reviews)

    assert kept == [e3, e1]
    assert removed == []
    assert suggested == ["E-3"]


def test_apply_reviews_removes_only_human_approved_e3() -> None:
    e3 = Evidence("E-3", "FW", "UNAUTH_MGMT_ENDPOINT", EvidenceLevel.E3, 0.5, "x:1")
    e1 = Evidence("E-1", "FW", "UNAUTH_MGMT_ENDPOINT", EvidenceLevel.E1, 0.9, "x:2")
    review = AIReviewResult(
        "E-3", "reject", "x", "noise", 0.9, True, "m", "v", 1
    )

    kept, removed, suggested = apply_ai_reviews(
        [e3, e1],
        [review],
        approved_rejections=["E-3"],
    )

    assert kept == [e1]
    assert removed == ["E-3"]
    assert suggested == ["E-3"]
    with pytest.raises(ValueError, match="非 E3"):
        apply_ai_reviews(
            [e1],
            [AIReviewResult("E-1", "reject", "x", "noise", 0.9, True, "m", "v", 1)],
        )
    with pytest.raises(ValueError, match="非 AI 建议项"):
        apply_ai_reviews([e3], [review], approved_rejections=["E-OTHER"])


def test_load_approved_review_ids_is_strict(tmp_path: Path) -> None:
    path = tmp_path / "approvals.json"
    path.write_text(
        json.dumps({"approved_evidence_ids": ["E-1", "E-2"]}),
        encoding="utf-8",
    )

    assert load_approved_review_ids(path) == ["E-1", "E-2"]

    path.write_text(json.dumps({"approved_evidence_ids": ["E-1", "E-1"]}), encoding="utf-8")
    with pytest.raises(ValueError, match="重复"):
        load_approved_review_ids(path)


def test_trace_excludes_key_and_raw_snippet(tmp_path: Path) -> None:
    result = AIReviewResult(
        evidence_id="E-1",
        decision="reject",
        grounded_quote="管理员帮助",
        reason="这只是帮助页链接",
        confidence=0.9,
        accepted=True,
        model="deepseek",
        prompt_version="v1",
        latency_ms=5,
        input_sha256="abc",
    )
    path = write_trace(tmp_path / "trace.jsonl", [result])
    text = path.read_text(encoding="utf-8")

    assert "secret-value" not in text
    assert "管理员帮助" not in text
    assert "这只是帮助页链接" not in text
    assert "grounded_quote_sha256" in text


def test_load_review_results_rejects_string_boolean(tmp_path: Path) -> None:
    path = tmp_path / "reviews.json"
    path.write_text(
        json.dumps(
            [
                {
                    "evidence_id": "E-1",
                    "decision": "reject",
                    "grounded_quote": "noise",
                    "reason": "noise",
                    "confidence": 0.9,
                    "accepted": "true",
                    "model": "m",
                    "prompt_version": "v1",
                    "latency_ms": 1,
                    "usage": {},
                    "request_id": "",
                    "input_sha256": "abc",
                    "error": "",
                }
            ]
        ),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="布尔"):
        load_review_results(path)


def test_prepare_inputs_reads_exact_e3_line_and_skips_missing_ref(
    tmp_path: Path,
) -> None:
    rootfs = tmp_path / "rootfs"
    (rootfs / "www").mkdir(parents=True)
    (rootfs / "www" / "home.asp").write_text(
        "line one\n<a href=\"/help\">help</a>\n", encoding="utf-8"
    )
    evidence = [
        Evidence(
            "E-1",
            "FW",
            "UNAUTH_MGMT_ENDPOINT",
            EvidenceLevel.E3,
            0.5,
            "www/home.asp:2",
        ),
        Evidence(
            "E-2",
            "FW",
            "UNAUTH_INFO_DISCLOSURE",
            EvidenceLevel.E3,
            0.4,
            "www/missing.asp:1",
        ),
        Evidence(
            "E-3",
            "FW",
            "UNAUTH_COMMAND_EXEC",
            EvidenceLevel.E1,
            0.9,
            "www/home.asp:1",
        ),
    ]

    inputs, skipped = build_review_inputs(
        evidence,
        rootfs,
        check_context={"UNAUTH_MGMT_ENDPOINT": "管理接口检查"},
    )

    assert len(inputs) == 1
    assert inputs[0].snippet == '<a href="/help">help</a>'
    assert inputs[0].context == "管理接口检查"
    assert skipped[0]["evidence_id"] == "E-2"
