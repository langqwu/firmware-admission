from __future__ import annotations

import json
from pathlib import Path

import pytest

from src.outcomes import (
    OUTCOMES_SCHEMA,
    OutcomesDocument,
    ProbeOutcome,
    load_outcomes,
    write_outcomes,
)


def test_clear_outcome_round_trip_and_existing_ref(tmp_path: Path) -> None:
    raw = tmp_path / "raw.log"
    raw.write_text("negative probe completed\n", encoding="utf-8")
    document = OutcomesDocument(
        firmware_id="FW1",
        run_id="RUN1",
        generated_at="2026-12-08T12:00:00+08:00",
        checks={
            "CHECK_A": ProbeOutcome(
                "CHECK_A",
                "clear",
                probe="closed-port",
                command="python -m src.probe_runner all",
                raw_ref="raw.log",
                observed="port refused connection",
            )
        },
    )
    path = write_outcomes(tmp_path / "outcomes.json", document)

    loaded = load_outcomes(path, expected_codes={"CHECK_A"}, base_dir=tmp_path)

    assert loaded.schema == OUTCOMES_SCHEMA
    assert loaded.firmware_id == "FW1"
    assert loaded.checks["CHECK_A"].status == "clear"


def test_clear_requires_probe_command_raw_and_observation() -> None:
    with pytest.raises(ValueError, match="probe"):
        ProbeOutcome(
            "CHECK_A",
            "clear",
            command="pytest",
            raw_ref="raw.log",
            observed="done",
        )


def test_missing_raw_ref_or_legacy_flat_outcomes_is_rejected(tmp_path: Path) -> None:
    document = {
        "schema": OUTCOMES_SCHEMA,
        "firmware_id": "FW1",
        "run_id": "RUN1",
        "generated_at": "2026-12-08T12:00:00+08:00",
        "checks": {
            "CHECK_A": {
                "status": "clear",
                "probe": "probe-a",
                "command": "pytest",
                "raw_ref": "missing.log",
                "observed": "done",
            }
        },
    }
    path = tmp_path / "outcomes.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(ValueError, match="不存在"):
        load_outcomes(path, base_dir=tmp_path)

    path.write_text('{"CHECK_A": "clear"}', encoding="utf-8")
    with pytest.raises(ValueError, match="扁平格式"):
        load_outcomes(path, base_dir=tmp_path)


def test_complete_outcomes_rejects_missing_checks(tmp_path: Path) -> None:
    raw = tmp_path / "raw.log"
    raw.write_text("done\n", encoding="utf-8")
    path = write_outcomes(
        tmp_path / "outcomes.json",
        OutcomesDocument(
            firmware_id="FW1",
            run_id="RUN1",
            generated_at="2026-12-08T12:00:00+08:00",
            checks={
                "CHECK_A": ProbeOutcome(
                    "CHECK_A",
                    "clear",
                    probe="probe-a",
                    command="pytest",
                    raw_ref="raw.log",
                    observed="done",
                )
            },
        ),
    )
    with pytest.raises(ValueError, match="缺少"):
        load_outcomes(
            path,
            expected_codes={"CHECK_A", "CHECK_B"},
            require_complete=True,
            base_dir=tmp_path,
        )
