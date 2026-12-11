from __future__ import annotations

from pathlib import Path

import pytest

from src.s3r_dataset import (
    _binary_pair,
    _text_pair,
    normalize_snippet,
    validate_rows,
)


def _row(index: int, role: str) -> dict[str, str]:
    return {
        "evidence_id": f"S3R-{index:04d}",
        "firmware_id": "A1",
        "check_code": "UNAUTH_MGMT_ENDPOINT",
        "raw_ref": f"etc/test.conf:{index}",
        "snippet": f"unique snippet {index}",
        "context": "UNAUTH_MGMT_ENDPOINT",
        "role": role,
        "pair_id": f"C1-01-{index // 2 + 1:02d}",
        "source_file": "materials/evidence_sample_a1.json",
        "source_evidence_id": f"E-A1-{index // 2 + 1:04d}",
        "selection_reason": "test",
    }


def test_text_pair_uses_nonempty_adjacent_line(tmp_path: Path) -> None:
    target = tmp_path / "etc" / "test.conf"
    target.parent.mkdir(parents=True)
    target.write_text("before\n\ncandidate\n\nafter\n", encoding="utf-8")

    candidate, control, control_line = _text_pair(tmp_path, "etc/test.conf", 3)

    assert candidate == "candidate"
    assert control == "after"
    assert control_line == 5
    assert normalize_snippet(" a\t b ") == "a b"


def test_binary_pair_uses_neighbor_printable_string(tmp_path: Path) -> None:
    payload = b"\x00/goform/a\x00\xff/neighbor\x00"
    target = tmp_path / "bin" / "httpd"
    target.parent.mkdir(parents=True)
    target.write_bytes(payload)

    candidate, control, control_offset = _binary_pair(
        tmp_path,
        "bin/httpd",
        payload.index(b"/goform/a") + 1,
    )

    assert candidate == "/goform/a"
    assert control == "/neighbor"
    assert control_offset == payload.index(b"/neighbor")


def test_validate_rows_rejects_old_overlap_and_forbidden_fields() -> None:
    rows = [_row(index, "candidate" if index % 2 else "control") for index in range(1, 25)]
    exclusions = {"evidence_ids": set(), "raw_refs": set(), "snippets": set()}
    assert validate_rows(rows, exclusions)["old_snippet_overlap"] == 0

    rows[0]["snippet"] = "old repeated"
    with pytest.raises(ValueError, match="重叠"):
        validate_rows(
            rows,
            {
                "evidence_ids": set(),
                "raw_refs": set(),
                "snippets": {"old repeated"},
            },
        )

    rows[0]["snippet"] = "unique replacement"
    rows[0]["label"] = "support"
    with pytest.raises(ValueError, match="禁止字段"):
        validate_rows(rows, exclusions)
