"""Testes unitários e negativos fail-closed do agregador de matriz do Reality Compiler."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import check_reality_compiler_gate as rc_gate  # noqa: E402


def _build_complete_verified_entries() -> dict[str, dict[str, object]]:
    """Constroi uma matriz com todos os 53 itens em VERIFIED_IN_SCOPE com evidencia."""
    return {
        item_id: {
            "status": "VERIFIED_IN_SCOPE",
            "evidence": [f"evidencia://verificacao/{item_id.lower()}"],
        }
        for item_id in rc_gate.ALL_CANONICAL_IDS
    }


def test_canonical_catalog_covers_rc_m01_m12_i01_i16_ac01_ac25() -> None:
    expected_m = tuple(f"RC-M{idx:02d}" for idx in range(1, 13))
    expected_i = tuple(f"RC-I{idx:02d}" for idx in range(1, 17))
    expected_ac = tuple(f"RC-AC{idx:02d}" for idx in range(1, 26))

    assert rc_gate.SUBSYSTEM_IDS == expected_m
    assert rc_gate.INVARIANT_IDS == expected_i
    assert rc_gate.ACCEPTANCE_CRITERIA_IDS == expected_ac
    assert len(rc_gate.ALL_CANONICAL_IDS) == 53
    assert rc_gate.ALL_CANONICAL_IDS == expected_m + expected_i + expected_ac


def test_freeze_remains_not_authorized_on_incomplete_matrix() -> None:
    """Teste consumidor fail-closed: matriz incompleta nunca autoriza freeze."""
    partial_entries = {
        "RC-M01": {
            "status": "VERIFIED_IN_SCOPE",
            "evidence": ["evidencia://verificacao/rc-m01"],
        },
        "RC-I01": {
            "status": "VERIFIED_IN_SCOPE",
            "evidence": ["evidencia://verificacao/rc-i01"],
        },
        "RC-AC01": {
            "status": "TESTED",
            "evidence": ["evidencia://teste/rc-ac01"],
        },
    }

    report = rc_gate.evaluate_reality_compiler_matrix(partial_entries)

    assert report["schema_version"] == rc_gate.GATE_REPORT_SCHEMA_VERSION
    assert report["freeze_status"] == rc_gate.FREEZE_NOT_AUTHORIZED
    assert report["matrix_complete"] is False
    assert report["summary"]["total_items"] == 53
    assert report["summary"]["verified_items"] == 2
    assert report["summary"]["missing_items"] == 50
    assert report["summary"]["unverified_items"] == 1
    assert "RC-AC01" in report["unverified_ids"]
    assert "RC-M02" in report["missing_ids"]
    assert "RC-I16" in report["missing_ids"]
    assert "RC-AC25" in report["missing_ids"]
    assert report["rc_ac21_vector_exporter"] == {
        "criterion": "RC-AC21",
        "status": "DEFERRED",
        "target": "lean-llm-agi/AcalEpistemic.lean",
    }
    assert any("matriz incompleta" in reason.lower() for reason in report["blocking_reasons"])


def test_empty_matrix_defaults_to_freeze_not_authorized() -> None:
    report = rc_gate.evaluate_reality_compiler_matrix(None)

    assert report["freeze_status"] == rc_gate.FREEZE_NOT_AUTHORIZED
    assert report["matrix_complete"] is False
    assert report["summary"]["total_items"] == 53
    assert report["summary"]["missing_items"] == 53
    assert report["summary"]["verified_items"] == 0
    assert report["summary"]["categories"]["subsystems"] == {
        "total": 12,
        "verified": 0,
        "unverified": 0,
        "missing": 12,
    }
    assert report["summary"]["categories"]["invariants"] == {
        "total": 16,
        "verified": 0,
        "unverified": 0,
        "missing": 16,
    }
    assert report["summary"]["categories"]["acceptance_criteria"] == {
        "total": 25,
        "verified": 0,
        "unverified": 0,
        "missing": 25,
    }


def test_verified_without_evidence_does_not_count_as_verified() -> None:
    entries = _build_complete_verified_entries()
    entries["RC-I04"] = {"status": "VERIFIED_IN_SCOPE", "evidence": []}

    report = rc_gate.evaluate_reality_compiler_matrix(entries)

    assert report["freeze_status"] == rc_gate.FREEZE_NOT_AUTHORIZED
    assert report["matrix_complete"] is False
    assert report["summary"]["verified_items"] == 52
    assert "RC-I04" in report["unverified_ids"]
    assert any("RC-I04" in reason for reason in report["blocking_reasons"])


def test_complete_matrix_still_emits_freeze_not_authorized_while_rc_ac21_deferred() -> None:
    """Rank 2 adia o exportador de vetores RC-AC21 para lean-llm-agi/AcalEpistemic.lean."""
    entries = _build_complete_verified_entries()

    report = rc_gate.evaluate_reality_compiler_matrix(entries)

    assert report["matrix_complete"] is True
    assert report["summary"]["verified_items"] == 53
    assert report["missing_ids"] == []
    assert report["unverified_ids"] == []
    assert report["freeze_status"] == rc_gate.FREEZE_NOT_AUTHORIZED
    assert report["rc_ac21_vector_exporter"]["status"] == "DEFERRED"
    assert report["rc_ac21_vector_exporter"]["target"] == "lean-llm-agi/AcalEpistemic.lean"
    assert any("RC-AC21" in reason for reason in report["blocking_reasons"])


def test_rejects_unknown_id_invalid_state_and_non_strict_json(tmp_path: Path) -> None:
    with pytest.raises(rc_gate.RealityCompilerGateError, match="FAIL_CLOSED"):
        rc_gate.evaluate_reality_compiler_matrix(
            {"RC-X99": {"status": "VERIFIED_IN_SCOPE", "evidence": ["evidencia://x"]}}
        )

    with pytest.raises(rc_gate.RealityCompilerGateError, match="FAIL_CLOSED"):
        rc_gate.evaluate_reality_compiler_matrix(
            {"RC-M01": {"status": "FROZEN_MAGIC", "evidence": ["evidencia://x"]}}
        )

    nan_file = tmp_path / "nan.json"
    nan_file.write_text(
        '{"items": {"RC-M01": {"status": "TESTED", "notes": NaN}}}', encoding="utf-8"
    )
    with pytest.raises(rc_gate.RealityCompilerGateError, match="FAIL_CLOSED"):
        rc_gate.load_matrix_file(nan_file)

    dup_file = tmp_path / "dup.json"
    dup_file.write_text(
        '{"items": {"RC-M01": {"status": "TESTED"}, "RC-M01": {"status": "IMPLEMENTED"}}}',
        encoding="utf-8",
    )
    with pytest.raises(rc_gate.RealityCompilerGateError, match="FAIL_CLOSED"):
        rc_gate.load_matrix_file(dup_file)

    extra_key_file = tmp_path / "extra.json"
    extra_key_file.write_text(
        json.dumps({"items": {"RC-M01": {"status": "TESTED", "unexpected": True}}}),
        encoding="utf-8",
    )
    with pytest.raises(rc_gate.RealityCompilerGateError, match="FAIL_CLOSED"):
        rc_gate.load_matrix_file(extra_key_file)


def test_cli_emits_freeze_not_authorized_and_writes_json_report(tmp_path: Path) -> None:
    matrix_path = tmp_path / "matrix.json"
    output_path = tmp_path / "report.json"
    matrix_path.write_text(
        json.dumps(
            {
                "schema_version": rc_gate.MATRIX_INPUT_SCHEMA_VERSION,
                "items": {
                    "RC-M01": {
                        "status": "SPECIFICATION_READY",
                        "evidence": ["docs/spec.md"],
                    }
                },
            }
        ),
        encoding="utf-8",
    )

    proc = subprocess.run(
        [
            sys.executable,
            str(SCRIPTS_DIR / "check_reality_compiler_gate.py"),
            "--matrix",
            str(matrix_path),
            "--output",
            str(output_path),
            "--json",
        ],
        capture_output=True,
        text=True,
        check=False,
    )

    assert proc.returncode == 1
    stdout_payload = json.loads(proc.stdout)
    file_payload = json.loads(output_path.read_text(encoding="utf-8"))
    assert stdout_payload == file_payload
    assert stdout_payload["freeze_status"] == "FREEZE_NOT_AUTHORIZED"
    assert stdout_payload["summary"]["missing_items"] == 52
    assert stdout_payload["summary"]["unverified_items"] == 1
