"""Tests for tools/scripts/sync_agi_params.py manifest generation and drift detection."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = ROOT / "tools" / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import sync_agi_params  # noqa: E402


def _seed_workspace(tmp_path: Path) -> Path:
    manifest_src = ROOT / "agi_params.json"
    (tmp_path / "agi_params.json").write_text(
        manifest_src.read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    (tmp_path / "lean-llm-agi").mkdir(parents=True, exist_ok=True)
    (tmp_path / "lean-llm-agi" / "AGI.lean").write_text(
        "import Mathlib\nimport Boundary\nimport AGIParams\n",
        encoding="utf-8",
    )
    (tmp_path / "arkhe-rsi-jax").mkdir(parents=True, exist_ok=True)
    (tmp_path / "arkhe-rsi-jax" / "validate_rsi_artifacts.py").write_text(
        "import agi_params\n",
        encoding="utf-8",
    )
    return tmp_path


def test_repo_agi_params_check_passes() -> None:
    assert sync_agi_params.main(["--check", "--root", str(ROOT)]) == 0


def test_generate_and_check_roundtrip(tmp_path: Path) -> None:
    ws = _seed_workspace(tmp_path)
    assert sync_agi_params.main(["--generate", "--root", str(ws)]) == 0
    assert sync_agi_params.main(["--check", "--root", str(ws)]) == 0


def test_check_fails_when_generated_lean_file_is_edited(tmp_path: Path) -> None:
    ws = _seed_workspace(tmp_path)
    assert sync_agi_params.main(["--generate", "--root", str(ws)]) == 0

    lean_path = ws / "lean-llm-agi" / "AGIParams.lean"
    original = lean_path.read_text(encoding="utf-8")
    lean_path.write_text(original.replace("0.8", "0.85"), encoding="utf-8")

    assert sync_agi_params.main(["--check", "--root", str(ws)]) == 1


def test_check_fails_when_generated_python_file_is_edited(tmp_path: Path) -> None:
    ws = _seed_workspace(tmp_path)
    assert sync_agi_params.main(["--generate", "--root", str(ws)]) == 0

    py_path = ws / "arkhe-rsi-jax" / "agi_params.py"
    original = py_path.read_text(encoding="utf-8")
    py_path.write_text(original.replace("0.25", "0.30"), encoding="utf-8")

    assert sync_agi_params.main(["--check", "--root", str(ws)]) == 1


def test_load_manifest_rejects_invalid_bounds(tmp_path: Path) -> None:
    bad_manifest = tmp_path / "agi_params.json"
    bad_payload = json.loads((ROOT / "agi_params.json").read_text(encoding="utf-8"))
    bad_payload["max_step_delta"] = 1.5
    bad_manifest.write_text(json.dumps(bad_payload), encoding="utf-8")

    with pytest.raises(ValueError, match="intervalo"):
        sync_agi_params.load_manifest(bad_manifest)
