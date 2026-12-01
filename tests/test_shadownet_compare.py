from __future__ import annotations

import json
from pathlib import Path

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
        "policy_rules": 2,
    }
    base.update(overrides)
    return base


def test_compare_exposes_scenario_differences():
    rows = compare_summaries(_summary("campus"), _summary("enterprise"))
    differ = [row.dimension for row in rows if row.differs]
    assert len(rows) >= 10
    assert len(differ) >= 4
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


def test_load_summary_requires_run_json(tmp_path):
    with pytest.raises(FileNotFoundError):
        load_summary(tmp_path)
    (tmp_path / "run.json").write_text(json.dumps({"scenario": "x"}), encoding="utf-8")
    assert load_summary(tmp_path)["scenario"] == "x"
