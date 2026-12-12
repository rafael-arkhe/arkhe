"""Unit tests for tools/scripts/sync_agi_params.py."""

from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path

import pytest

SCRIPTS_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = Path(__file__).resolve().parents[3]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import sync_agi_params  # noqa: E402


def _stage_minimal_repo(tmp_path: Path) -> Path:
    """Copy manifest and wired consumer files into a temporary repo root."""
    files = [
        sync_agi_params.MANIFEST_REL,
        sync_agi_params.LEAN_MODULE_REL,
        sync_agi_params.PYTHON_MODULE_REL,
        sync_agi_params.RUST_MODULE_REL,
        sync_agi_params.LEAN_AGI_REL,
        sync_agi_params.LEAN_LAKEFILE_REL,
        sync_agi_params.PYTHON_VALIDATOR_REL,
        sync_agi_params.RUST_LIB_REL,
        sync_agi_params.RUST_VERIFIER_REL,
        sync_agi_params.RUST_ROLLBACK_REL,
    ]
    for rel in files:
        dst = tmp_path / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(REPO_ROOT / rel, dst)
    return tmp_path


def test_check_passes_on_real_repo():
    assert sync_agi_params.main(["--check", "--root", str(REPO_ROOT)]) == 0


@pytest.mark.parametrize(
    "target_rel",
    [
        sync_agi_params.LEAN_MODULE_REL,
        sync_agi_params.PYTHON_MODULE_REL,
        sync_agi_params.RUST_MODULE_REL,
    ],
)
def test_check_detects_manual_edit_drift(tmp_path: Path, target_rel: Path):
    root = _stage_minimal_repo(tmp_path)
    target = root / target_rel
    target.write_text(target.read_text(encoding="utf-8") + "\n// drift\n", encoding="utf-8")
    assert sync_agi_params.main(["--check", "--root", str(root)]) == 1


def test_check_detects_missing_lean_import(tmp_path: Path):
    root = _stage_minimal_repo(tmp_path)
    agi_lean = root / sync_agi_params.LEAN_AGI_REL
    content = agi_lean.read_text(encoding="utf-8").replace("import AGIParams\n", "")
    agi_lean.write_text(content, encoding="utf-8")
    assert sync_agi_params.main(["--check", "--root", str(root)]) == 1


def test_check_detects_missing_python_import(tmp_path: Path):
    root = _stage_minimal_repo(tmp_path)
    py_val = root / sync_agi_params.PYTHON_VALIDATOR_REL
    content = py_val.read_text(encoding="utf-8").replace("import agi_params  # noqa: E402\n", "")
    py_val.write_text(content, encoding="utf-8")
    assert sync_agi_params.main(["--check", "--root", str(root)]) == 1


def test_check_detects_missing_rust_module_declaration(tmp_path: Path):
    root = _stage_minimal_repo(tmp_path)
    rust_lib = root / sync_agi_params.RUST_LIB_REL
    content = rust_lib.read_text(encoding="utf-8").replace("pub mod agi_params;\n", "")
    rust_lib.write_text(content, encoding="utf-8")
    assert sync_agi_params.main(["--check", "--root", str(root)]) == 1


def test_generate_restores_parity_after_manifest_change(tmp_path: Path):
    root = _stage_minimal_repo(tmp_path)
    manifest_path = root / sync_agi_params.MANIFEST_REL
    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    data["safety_floor"] = 0.85
    manifest_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")

    assert sync_agi_params.main(["--check", "--root", str(root)]) == 1
    assert sync_agi_params.main(["--generate", "--root", str(root)]) == 0
    assert sync_agi_params.main(["--check", "--root", str(root)]) == 0


def test_rejects_invalid_perturbation_budget(tmp_path: Path):
    root = _stage_minimal_repo(tmp_path)
    manifest_path = root / sync_agi_params.MANIFEST_REL
    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    data["perturbation_budget"] = 0.5
    manifest_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    assert sync_agi_params.main(["--check", "--root", str(root)]) == 1
