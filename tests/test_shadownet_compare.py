from __future__ import annotations

import json

import pytest

from src.shadownet.compare import compare_summaries, load_summary, render_markdown


def _summary(name: str, **overrides):
    base = {
        "run_id": f"{name}-1",
        "scenario": name,
        "profile": f"{name}_profile",
        "scenario_facts": {
            "egress_default": "allow" if name == "campus" else "deny",
            "ingress_default": "deny",
            "ingress_rules": 2 if name == "campus" else 1,
            "egress_allow": 1 if name == "campus" else 2,
            "egress_deny": 1 if name == "campus" else 2,
            "assurance_min": 0.6 if name == "campus" else 0.7,
            "required_checks": ["A", "B"] if name == "campus" else ["A", "B", "C"],
            "unknown_sink_action": "accept" if name == "campus" else "drop",
        },
        "decision": {"verdict": "conditional", "confidence": 0.9, "exposure": 0.9323943},
        "evidence": 7,
        "decision_basis": "static+runtime" if name == "campus" else "device-tap",
        "policy_rules": 2,
        "policy_rule_texts": [f"permit tcp any host {name}.example eq 443"],
    }
    base.update(overrides)
    return base


def test_compare_exposes_scenario_differences():
    rows = compare_summaries(_summary("campus"), _summary("enterprise"))
    differ = [row.dimension for row in rows if row.differs]
    assert len(rows) == 17
    assert len({row.dimension for row in rows}) == 17
    assert len(differ) == 11
    for expected in (
        "出向默认动作",
        "入向放行条数",
        "未登记域名处置",
        "保障度下限",
        "必检项",
    ):
        assert expected in differ


def test_compare_marks_identical_dimensions():
    rows = compare_summaries(_summary("campus"), _summary("campus"))
    assert [row for row in rows if row.differs] == []


def test_markdown_is_deterministic_and_timestamp_free():
    left, right = _summary("campus"), _summary("enterprise")
    first = render_markdown(compare_summaries(left, right), "campus", "enterprise")
    second = render_markdown(compare_summaries(left, right), "campus", "enterprise")
    assert first == second
    assert "2026-" not in first and "T0" not in first
    assert first.startswith("# 场景对比")
    assert "**是**" in first


def test_missing_fields_are_marked_explicitly():
    left = _summary("campus")
    del left["scenario_facts"]
    del left["policy_rule_texts"]
    del left["decision"]
    rows = {row.dimension: row for row in compare_summaries(left, _summary("enterprise"))}
    assert rows["归档字段"].left == "缺少 scenario_facts"
    assert rows["归档字段"].right == "完整"
    assert rows["放行规则"].left == "（归档缺少该字段）"
    assert rows["判定"].left == "（归档缺少该字段）"


def test_empty_policy_differs_from_missing_policy():
    left = _summary("campus", policy_rule_texts=[])
    rows = {row.dimension: row for row in compare_summaries(left, _summary("enterprise"))}
    assert rows["放行规则"].left == "（无放行规则）"


def test_load_summary_requires_run_json(tmp_path):
    with pytest.raises(FileNotFoundError):
        load_summary(tmp_path)
    (tmp_path / "run.json").write_text(json.dumps({"scenario": "x"}), encoding="utf-8")
    assert load_summary(tmp_path)["scenario"] == "x"
