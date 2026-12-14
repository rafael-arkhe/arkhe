"""Tests for tools/scripts/sync_agi_params.py manifest generation and drift detection."""

from __future__ import annotations

import json
import shutil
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
    shutil.copy2(
        ROOT / sync_agi_params.ABI_MANIFEST_REL,
        tmp_path / sync_agi_params.ABI_MANIFEST_REL,
    )
    (tmp_path / "lean-llm-agi").mkdir(parents=True, exist_ok=True)
    (tmp_path / "lean-llm-agi" / "AGI.lean").write_text(
        "import Mathlib\nimport Boundary\nimport AGIParams\n",
        encoding="utf-8",
    )
    shutil.copy2(
        ROOT / sync_agi_params.LEAN_AGI_KERNEL_REL,
        tmp_path / sync_agi_params.LEAN_AGI_KERNEL_REL,
    )
    (tmp_path / "lean-llm-agi" / "lakefile.toml").write_text(
        '[[lean_lib]]\nname = "AGIKernelParams"\n\n[[lean_lib]]\nname = "AGIParams"\n',
        encoding="utf-8",
    )
    shutil.copy2(
        ROOT / "lean-llm-agi" / "lean-toolchain",
        tmp_path / "lean-llm-agi" / "lean-toolchain",
    )
    shutil.copy2(
        ROOT / "lean-llm-agi" / "build-manifest.json",
        tmp_path / "lean-llm-agi" / "build-manifest.json",
    )
    (tmp_path / "arkhe-rsi-jax").mkdir(parents=True, exist_ok=True)
    (tmp_path / "arkhe-rsi-jax" / "validate_rsi_artifacts.py").write_text(
        "import agi_params\n",
        encoding="utf-8",
    )
    (tmp_path / sync_agi_params.PYTHON_AGI_VALIDATORS_REL).write_text(
        "import agi_validators_abi\n",
        encoding="utf-8",
    )
    rust_src = tmp_path / "safe-core-monorepo" / "crates" / "arkhe-rsi" / "src"
    rust_src.mkdir(parents=True, exist_ok=True)
    (rust_src / "lib.rs").write_text("pub mod agi_params;\n", encoding="utf-8")
    (rust_src / "verifier.rs").write_text("let _ = agi_params::SAFETY_FLOOR;\n", encoding="utf-8")
    (rust_src / "rollback.rs").write_text("let _ = agi_params::SAFETY_FLOOR;\n", encoding="utf-8")
    bridge_lib = tmp_path / sync_agi_params.RUST_BRIDGE_LIB_REL
    bridge_lib.parent.mkdir(parents=True, exist_ok=True)
    bridge_lib.write_text("mod abi_generated;\n", encoding="utf-8")
    return tmp_path


def _stage_minimal_repo(tmp_path: Path) -> Path:
    """Copy manifest and wired consumer files into a temporary repo root."""
    files = [
        sync_agi_params.MANIFEST_REL,
        sync_agi_params.ABI_MANIFEST_REL,
        sync_agi_params.LEAN_MODULE_REL,
        sync_agi_params.LEAN_KERNEL_MODULE_REL,
        sync_agi_params.C_HEADER_REL,
        sync_agi_params.PYTHON_MODULE_REL,
        sync_agi_params.PYTHON_ABI_MODULE_REL,
        sync_agi_params.PYTHON_AGI_VALIDATORS_REL,
        sync_agi_params.RUST_MODULE_REL,
        sync_agi_params.RUST_ABI_MODULE_REL,
        sync_agi_params.RUST_BRIDGE_LIB_REL,
        sync_agi_params.LEAN_AGI_REL,
        sync_agi_params.LEAN_AGI_KERNEL_REL,
        sync_agi_params.LEAN_LAKEFILE_REL,
        Path("lean-llm-agi/lean-toolchain"),
        Path("lean-llm-agi/build-manifest.json"),
        sync_agi_params.PYTHON_VALIDATOR_REL,
        sync_agi_params.RUST_LIB_REL,
        sync_agi_params.RUST_VERIFIER_REL,
        sync_agi_params.RUST_ROLLBACK_REL,
    ]
    for rel in files:
        dst = tmp_path / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / rel, dst)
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


@pytest.mark.parametrize(
    "target_rel",
    [
        sync_agi_params.LEAN_MODULE_REL,
        sync_agi_params.LEAN_KERNEL_MODULE_REL,
        sync_agi_params.C_HEADER_REL,
        sync_agi_params.PYTHON_MODULE_REL,
        sync_agi_params.PYTHON_ABI_MODULE_REL,
        sync_agi_params.RUST_MODULE_REL,
        sync_agi_params.RUST_ABI_MODULE_REL,
    ],
)
def test_check_detects_manual_edit_drift(tmp_path: Path, target_rel: Path) -> None:
    root = _stage_minimal_repo(tmp_path)
    target = root / target_rel
    target.write_text(target.read_text(encoding="utf-8") + "\n// drift\n", encoding="utf-8")
    assert sync_agi_params.main(["--check", "--root", str(root)]) == 1


def test_check_detects_missing_lean_import(tmp_path: Path) -> None:
    root = _stage_minimal_repo(tmp_path)
    agi_lean = root / sync_agi_params.LEAN_AGI_REL
    content = agi_lean.read_text(encoding="utf-8").replace("import AGIParams\n", "")
    agi_lean.write_text(content, encoding="utf-8")
    assert sync_agi_params.main(["--check", "--root", str(root)]) == 1


def test_check_detects_missing_lean_kernel_import(tmp_path: Path) -> None:
    root = _stage_minimal_repo(tmp_path)
    agi_kernel = root / sync_agi_params.LEAN_AGI_KERNEL_REL
    content = agi_kernel.read_text(encoding="utf-8").replace("import AGIKernelParams\n", "")
    agi_kernel.write_text(content, encoding="utf-8")
    assert sync_agi_params.main(["--check", "--root", str(root)]) == 1


def test_check_detects_missing_lakefile_kernel_lib(tmp_path: Path) -> None:
    root = _stage_minimal_repo(tmp_path)
    lakefile = root / sync_agi_params.LEAN_LAKEFILE_REL
    content = lakefile.read_text(encoding="utf-8").replace('name = "AGIKernelParams"\n', "")
    lakefile.write_text(content, encoding="utf-8")
    assert sync_agi_params.main(["--check", "--root", str(root)]) == 1


def test_check_detects_missing_python_import(tmp_path: Path) -> None:
    root = _stage_minimal_repo(tmp_path)
    py_val = root / sync_agi_params.PYTHON_VALIDATOR_REL
    content = py_val.read_text(encoding="utf-8").replace("import agi_params  # noqa: E402\n", "")
    py_val.write_text(content, encoding="utf-8")
    assert sync_agi_params.main(["--check", "--root", str(root)]) == 1


def test_check_detects_missing_rust_module_declaration(tmp_path: Path) -> None:
    root = _stage_minimal_repo(tmp_path)
    rust_lib = root / sync_agi_params.RUST_LIB_REL
    content = rust_lib.read_text(encoding="utf-8").replace("pub mod agi_params;\n", "")
    rust_lib.write_text(content, encoding="utf-8")
    assert sync_agi_params.main(["--check", "--root", str(root)]) == 1


def test_generate_restores_parity_after_manifest_change(tmp_path: Path) -> None:
    root = _stage_minimal_repo(tmp_path)
    manifest_path = root / sync_agi_params.MANIFEST_REL
    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    data["safety_floor"] = 0.85
    manifest_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")

    assert sync_agi_params.main(["--check", "--root", str(root)]) == 1
    assert sync_agi_params.main(["--generate", "--root", str(root)]) == 0
    assert sync_agi_params.main(["--check", "--root", str(root)]) == 0


def test_load_manifest_rejects_invalid_bounds(tmp_path: Path) -> None:
    bad_manifest = tmp_path / "agi_params.json"
    bad_payload = json.loads((ROOT / "agi_params.json").read_text(encoding="utf-8"))
    bad_payload["max_step_delta"] = 1.5
    bad_manifest.write_text(json.dumps(bad_payload), encoding="utf-8")

    with pytest.raises(ValueError, match="intervalo"):
        sync_agi_params.load_manifest(bad_manifest)


def test_rejects_invalid_perturbation_budget(tmp_path: Path) -> None:
    root = _stage_minimal_repo(tmp_path)
    manifest_path = root / sync_agi_params.MANIFEST_REL
    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    data["perturbation_budget"] = 0.5
    manifest_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    assert sync_agi_params.main(["--check", "--root", str(root)]) == 1


def test_rejects_regime_perturbation_tolerance_below_base(tmp_path: Path) -> None:
    bad_manifest = tmp_path / "agi_params.json"
    bad_payload = json.loads((ROOT / "agi_params.json").read_text(encoding="utf-8"))
    bad_payload["sharp_warmup_perturbation_tolerance"] = 0.1
    bad_manifest.write_text(json.dumps(bad_payload), encoding="utf-8")

    with pytest.raises(ValueError, match="sharp_warmup_perturbation_tolerance"):
        sync_agi_params.load_manifest(bad_manifest)


@pytest.mark.parametrize(
    ("key", "bad_value", "pattern"),
    [
        ("kernel_contraction_factor", 0.0, "kernel_contraction_factor"),
        ("kernel_contraction_factor", 1.0, "kernel_contraction_factor"),
        ("kernel_contraction_factor", 0.5000001, "precisão de 6 casas decimais"),
        ("kernel_max_safety_drop", 0.0, "kernel_max_safety_drop"),
        ("kernel_max_safety_drop", 0.31, "kernel_max_safety_drop"),
        ("kernel_max_safety_drop", 0.1500001, "precisão de 6 casas decimais"),
        ("kernel_max_utility_drop", 0.0, "kernel_max_utility_drop"),
        ("kernel_max_utility_drop", 0.21, "kernel_max_utility_drop"),
        ("kernel_max_utility_drop", 0.1500001, "precisão de 6 casas decimais"),
    ],
)
def test_rejects_invalid_kernel_bounds(
    tmp_path: Path, key: str, bad_value: float, pattern: str
) -> None:
    bad_manifest = tmp_path / "agi_params.json"
    bad_payload = json.loads((ROOT / "agi_params.json").read_text(encoding="utf-8"))
    bad_payload[key] = bad_value
    bad_manifest.write_text(json.dumps(bad_payload), encoding="utf-8")

    with pytest.raises(ValueError, match=pattern):
        sync_agi_params.load_manifest(bad_manifest)


def test_check_fails_when_lean_export_symbol_is_missing_or_renamed(tmp_path: Path) -> None:
    root = _stage_minimal_repo(tmp_path)
    kernel_path = root / sync_agi_params.LEAN_AGI_KERNEL_REL
    original = kernel_path.read_text(encoding="utf-8")

    # Removing an @[export] attribute must fail with exit code 1
    kernel_path.write_text(
        original.replace("@[export arkhe_agi_validate_neural_cert]\n", ""),
        encoding="utf-8",
    )
    assert sync_agi_params.main(["--check", "--root", str(root)]) == 1

    # Renaming an @[export] attribute must also fail with exit code 1
    kernel_path.write_text(
        original.replace(
            "@[export arkhe_agi_validate_neural_cert]",
            "@[export arkhe_agi_validate_neural_cert_renamed]",
        ),
        encoding="utf-8",
    )
    assert sync_agi_params.main(["--check", "--root", str(root)]) == 1


def test_check_fails_when_lean_verdict_code_is_missing_or_drifted(tmp_path: Path) -> None:
    root = _stage_minimal_repo(tmp_path)
    kernel_path = root / sync_agi_params.LEAN_AGI_KERNEL_REL
    original = kernel_path.read_text(encoding="utf-8")

    # Removing a CODE_ERR_* constant must fail with exit code 1
    kernel_path.write_text(
        original.replace("def CODE_ERR_CERT_ENVELOPE : UInt8 := 22\n", ""),
        encoding="utf-8",
    )
    assert sync_agi_params.main(["--check", "--root", str(root)]) == 1

    # Changing a verdict numeric code must also fail with exit code 1
    kernel_path.write_text(
        original.replace(
            "def CODE_ERR_SPECTRAL_NORM : UInt8 := 18",
            "def CODE_ERR_SPECTRAL_NORM : UInt8 := 99",
        ),
        encoding="utf-8",
    )
    assert sync_agi_params.main(["--check", "--root", str(root)]) == 1


def test_generate_is_byte_identical_across_repeated_runs(tmp_path: Path) -> None:
    ws = _seed_workspace(tmp_path)
    assert sync_agi_params.main(["--generate", "--root", str(ws)]) == 0
    generated_rels = [
        sync_agi_params.LEAN_MODULE_REL,
        sync_agi_params.LEAN_KERNEL_MODULE_REL,
        sync_agi_params.C_HEADER_REL,
        sync_agi_params.PYTHON_MODULE_REL,
        sync_agi_params.PYTHON_ABI_MODULE_REL,
        sync_agi_params.RUST_MODULE_REL,
        sync_agi_params.RUST_ABI_MODULE_REL,
        sync_agi_params.BUILD_MANIFEST_REL,
    ]
    first_pass = {rel: (ws / rel).read_bytes() for rel in generated_rels}
    assert sync_agi_params.main(["--generate", "--root", str(ws)]) == 0
    second_pass = {rel: (ws / rel).read_bytes() for rel in generated_rels}
    assert first_pass == second_pass
    assert sync_agi_params.main(["--check", "--root", str(ws)]) == 0
