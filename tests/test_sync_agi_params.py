"""Tests for tools/scripts/sync_agi_params.py manifest generation and drift detection."""

from __future__ import annotations

import ast
import json
import shutil
import sys
import tempfile
import unittest
from decimal import Decimal
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = ROOT / "tools" / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import strict_json_f01  # noqa: E402
import sync_agi_params  # noqa: E402
import sync_zeno_params  # noqa: E402
from strict_json_f01 import StrictJsonError, parse_strict_json  # noqa: E402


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
    (tmp_path / "lean-llm-agi" / "NeuralAbstraction.lean").write_text(
        "import AGIParams\n-- AGIKernelParams.MAX_SPECTRAL_NORM_NAT\n",
        encoding="utf-8",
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
    shutil.copy2(
        ROOT / sync_agi_params.LEAN_VECTORS_REL,
        tmp_path / sync_agi_params.LEAN_VECTORS_REL,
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
    (tmp_path / "arkhe-rsi-jax" / "smt_tanh_audit.py").write_text(
        "import agi_params\n_ = agi_params.MAX_IBP_RADIUS\n",
        encoding="utf-8",
    )
    (tmp_path / "arkhe-rsi-jax" / "neural_certificate.py").write_text(
        "import agi_params\n_ = agi_params.MAX_IBP_RADIUS_E6\n",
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
        sync_agi_params.PYTHON_ABI_MODULE_REL,
        sync_agi_params.PYTHON_AGI_VALIDATORS_REL,
        sync_agi_params.RUST_MODULE_REL,
        sync_agi_params.LEAN_AGI_REL,
        sync_agi_params.LEAN_AGI_KERNEL_REL,
        sync_agi_params.LEAN_LAKEFILE_REL,
        Path("lean-llm-agi/lean-toolchain"),
        Path("lean-llm-agi/build-manifest.json"),
        sync_agi_params.LEAN_VECTORS_REL,
        sync_agi_params.RUST_LIB_REL,
        sync_agi_params.RUST_VERIFIER_REL,
        sync_agi_params.RUST_ROLLBACK_REL,
    ]
    for rel in files:
        dst = tmp_path / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / rel, dst)

    if (ROOT / sync_agi_params.RUST_BRIDGE_LIB_REL).exists() and (
        ROOT / sync_agi_params.RUST_ABI_MODULE_REL
    ).exists():
        for rel in (sync_agi_params.RUST_ABI_MODULE_REL, sync_agi_params.RUST_BRIDGE_LIB_REL):
            dst = tmp_path / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / rel, dst)
    else:
        abi_manifest = sync_agi_params.load_abi_manifest(ROOT / sync_agi_params.ABI_MANIFEST_REL)
        rust_abi_dst = tmp_path / sync_agi_params.RUST_ABI_MODULE_REL
        rust_abi_dst.parent.mkdir(parents=True, exist_ok=True)
        rust_abi_dst.write_text(
            sync_agi_params.render_rust_abi_module(abi_manifest),
            encoding="utf-8",
        )
        bridge_lib_dst = tmp_path / sync_agi_params.RUST_BRIDGE_LIB_REL
        bridge_lib_dst.parent.mkdir(parents=True, exist_ok=True)
        bridge_lib_dst.write_text("mod abi_generated;\n", encoding="utf-8")

    neural_dst = tmp_path / sync_agi_params.LEAN_NEURAL_ABSTRACTION_REL
    if (ROOT / sync_agi_params.LEAN_NEURAL_ABSTRACTION_REL).exists():
        shutil.copy2(ROOT / sync_agi_params.LEAN_NEURAL_ABSTRACTION_REL, neural_dst)
    else:
        neural_dst.write_text(
            "import AGIParams\n-- AGIKernelParams.MAX_SPECTRAL_NORM_NAT\n",
            encoding="utf-8",
        )

    if (ROOT / sync_agi_params.PYTHON_VALIDATOR_REL).exists() and (
        ROOT / sync_agi_params.PYTHON_MODULE_REL
    ).exists():
        for rel in (
            sync_agi_params.PYTHON_MODULE_REL,
            sync_agi_params.PYTHON_VALIDATOR_REL,
            sync_agi_params.PYTHON_SMT_AUDIT_REL,
            sync_agi_params.PYTHON_NEURAL_CERT_REL,
        ):
            dst = tmp_path / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / rel, dst)
    else:
        py_params = sync_agi_params.load_manifest(ROOT / sync_agi_params.MANIFEST_REL)
        py_module_dst = tmp_path / sync_agi_params.PYTHON_MODULE_REL
        py_module_dst.parent.mkdir(parents=True, exist_ok=True)
        py_module_dst.write_text(
            sync_agi_params.render_python_module(py_params),
            encoding="utf-8",
        )
        py_validator_dst = tmp_path / sync_agi_params.PYTHON_VALIDATOR_REL
        py_validator_dst.write_text("import agi_params  # noqa: E402\n", encoding="utf-8")
        (tmp_path / sync_agi_params.PYTHON_SMT_AUDIT_REL).write_text(
            "import agi_params\n_ = agi_params.MAX_IBP_RADIUS\n",
            encoding="utf-8",
        )
        (tmp_path / sync_agi_params.PYTHON_NEURAL_CERT_REL).write_text(
            "import agi_params\n_ = agi_params.MAX_IBP_RADIUS_E6\n",
            encoding="utf-8",
        )
    return tmp_path


def test_repo_agi_params_check_passes() -> None:
    assert sync_agi_params.main(["--check", "--skip-external-rsi", "--root", str(ROOT)]) == 0
    if not (ROOT / "arkhe-rsi-jax").exists():
        assert sync_agi_params.main(["--check", "--root", str(ROOT)]) == 1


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
    data["utility_floor"] = 0.75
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
        ("kernel_contraction_factor", 0.5, "insatisfazíveis"),
        ("kernel_contraction_factor", 0.899999, "insatisfazíveis"),
        ("kernel_contraction_factor", 0.9000001, "precisão de 6 casas decimais"),
        ("kernel_max_safety_drop", 0.0, "kernel_max_safety_drop"),
        ("kernel_max_safety_drop", 0.15, "envelope de 1/4 da margem de segurança"),
        ("kernel_max_safety_drop", 0.050001, "envelope de 1/4 da margem de segurança"),
        ("kernel_max_safety_drop", 0.31, "kernel_max_safety_drop"),
        ("kernel_max_safety_drop", 0.0500001, "precisão de 6 casas decimais"),
        ("kernel_max_utility_drop", 0.0, "kernel_max_utility_drop"),
        ("kernel_max_utility_drop", 0.06, "não pode exceder kernel_max_safety_drop"),
        ("kernel_max_utility_drop", 0.21, "kernel_max_utility_drop"),
        ("kernel_max_utility_drop", 0.0500001, "precisão de 6 casas decimais"),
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


def test_declarative_registry_is_single_source_of_truth() -> None:
    registry_keys = tuple(spec.key for spec in sync_agi_params.PARAM_REGISTRY)
    assert len(registry_keys) == 26
    assert len(set(registry_keys)) == len(registry_keys)
    assert sync_agi_params.REQUIRED_KEYS == registry_keys
    assert set(sync_agi_params.PARAM_SPECS_BY_KEY.keys()) == set(registry_keys)

    for relation in sync_agi_params.PARAM_RELATIONS:
        assert relation.keys, f"Relação '{relation.name}' deve declarar as chaves referenciadas."
        for key in relation.keys:
            assert key in sync_agi_params.PARAM_SPECS_BY_KEY, (
                f"Chave '{key}' em PARAM_RELATIONS[{relation.name}] ausente de PARAM_REGISTRY."
            )


def test_rendered_artifacts_cover_every_declared_registry_key() -> None:
    params = sync_agi_params.load_manifest(ROOT / sync_agi_params.MANIFEST_REL)
    assert set(params.keys()) == set(sync_agi_params.REQUIRED_KEYS)

    lean_text = sync_agi_params.render_lean_module(params)
    kernel_text = sync_agi_params.render_lean_kernel_module(params)
    c_header = sync_agi_params.render_c_header(params)
    py_text = sync_agi_params.render_python_module(params)
    rust_text = sync_agi_params.render_rust_module(params)

    py_namespace: dict[str, object] = {}
    exec(compile(py_text, "agi_params.py", "exec"), py_namespace)
    py_dict = py_namespace["AGI_PARAMS"]
    assert isinstance(py_dict, dict)
    assert tuple(py_dict.keys()) == sync_agi_params.REQUIRED_KEYS

    for spec in sync_agi_params.PARAM_REGISTRY:
        assert f"def {spec.key} : ℝ :=" in lean_text
        assert f"pub const {spec.rust_name}: f64 =" in rust_text
        assert spec.python_name in py_namespace
        assert isinstance(py_namespace[spec.python_name], float)
        if spec.emit_py_e6:
            assert f"{spec.python_name}_E6" in py_namespace
            assert isinstance(py_namespace[f"{spec.python_name}_E6"], int)
        if spec.lean_kernel_name is not None:
            assert f"def {spec.lean_kernel_name}_NAT : Nat :=" in kernel_text
            assert f"def {spec.lean_kernel_name}_U64 : UInt64 :=" in kernel_text
        if spec.c_macro is not None:
            assert f"#define {spec.c_macro}" in c_header

    for err_macro, err_code in (
        ("ARKHE_AGI_ERR_GOAL_DRIFT", "14U"),
        ("ARKHE_AGI_ERR_PREF_INCONSISTENT", "15U"),
        ("ARKHE_AGI_ERR_META_GEN_GAP", "16U"),
        ("ARKHE_AGI_ERR_CAUSAL_MARGIN", "17U"),
    ):
        assert f"#define {err_macro}" in c_header
        assert err_code in c_header


@pytest.mark.parametrize(
    ("key", "bad_value", "pattern"),
    [
        ("max_spectral_norm", 0.0, "max_spectral_norm"),
        ("max_lipschitz_bound", 0.0, "max_lipschitz_bound"),
        ("max_ibp_radius", 0.0, "max_ibp_radius"),
        ("max_ibp_radius", 1.5, "max_ibp_radius"),
        ("max_meta_drift", 0.0, "max_meta_drift"),
        ("max_spectral_norm", 4.0, "max_lipschitz_bound"),
    ],
)
def test_rejects_invalid_neural_cert_bounds(
    tmp_path: Path, key: str, bad_value: float, pattern: str
) -> None:
    bad_manifest = tmp_path / "agi_params.json"
    bad_payload = json.loads((ROOT / "agi_params.json").read_text(encoding="utf-8"))
    bad_payload[key] = bad_value
    bad_manifest.write_text(json.dumps(bad_payload), encoding="utf-8")

    with pytest.raises(ValueError, match=pattern):
        sync_agi_params.load_manifest(bad_manifest)


def test_load_manifest_rejects_missing_or_extra_keys(tmp_path: Path) -> None:
    base_payload = json.loads((ROOT / "agi_params.json").read_text(encoding="utf-8"))

    missing_payload = dict(base_payload)
    missing_payload.pop("max_ibp_radius")
    missing_manifest = tmp_path / "missing.json"
    missing_manifest.write_text(json.dumps(missing_payload), encoding="utf-8")
    with pytest.raises(ValueError, match="Chaves obrigatórias ausentes"):
        sync_agi_params.load_manifest(missing_manifest)

    extra_payload = dict(base_payload)
    extra_payload["undeclared_param"] = 0.5
    extra_manifest = tmp_path / "extra.json"
    extra_manifest.write_text(json.dumps(extra_payload), encoding="utf-8")
    with pytest.raises(ValueError, match="Chaves desconhecidas"):
        sync_agi_params.load_manifest(extra_manifest)


def test_generated_modules_export_neural_certificate_constants() -> None:
    params = sync_agi_params.load_manifest(ROOT / sync_agi_params.MANIFEST_REL)
    py_content = sync_agi_params.render_python_module(params)
    for expected in (
        "MAX_SPECTRAL_NORM: float = 2.51",
        "MAX_LIPSCHITZ_BOUND: float = 10.0",
        "MAX_IBP_RADIUS: float = 0.5",
        "MAX_META_DRIFT: float = 5.0",
        "MAX_SPECTRAL_NORM_E6: int = 2510000",
        "MAX_LIPSCHITZ_BOUND_E6: int = 10000000",
        "MAX_IBP_RADIUS_E6: int = 500000",
        "MAX_META_DRIFT_E6: int = 5000000",
        '"max_spectral_norm": 2.51,',
        '"max_lipschitz_bound": 10.0,',
        '"max_ibp_radius": 0.5,',
        '"max_meta_drift": 5.0,',
    ):
        assert expected in py_content

    kernel_content = (ROOT / sync_agi_params.LEAN_KERNEL_MODULE_REL).read_text(encoding="utf-8")
    for expected in (
        "def MAX_SPECTRAL_NORM_NAT : Nat := 2510000",
        "def MAX_SPECTRAL_NORM_U64 : UInt64 := 2510000",
        "def MAX_LIPSCHITZ_BOUND_NAT : Nat := 10000000",
        "def MAX_LIPSCHITZ_BOUND_U64 : UInt64 := 10000000",
        "def MAX_IBP_RADIUS_NAT : Nat := 500000",
        "def MAX_IBP_RADIUS_U64 : UInt64 := 500000",
        "def MAX_META_DRIFT_NAT : Nat := 5000000",
        "def MAX_META_DRIFT_U64 : UInt64 := 5000000",
    ):
        assert expected in kernel_content

    rust_content = (ROOT / sync_agi_params.RUST_MODULE_REL).read_text(encoding="utf-8")
    for expected in (
        "pub const MAX_SPECTRAL_NORM: f64 = 2.51;",
        "pub const MAX_LIPSCHITZ_BOUND: f64 = 10.0;",
        "pub const MAX_IBP_RADIUS: f64 = 0.5;",
        "pub const MAX_META_DRIFT: f64 = 5.0;",
    ):
        assert expected in rust_content


def test_check_fails_when_exported_validator_missing_from_golden_vectors(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = _stage_minimal_repo(tmp_path)
    vectors_path = repo / sync_agi_params.LEAN_VECTORS_REL
    payload = json.loads(vectors_path.read_text(encoding="utf-8"))
    payload.pop("validate_neural_cert")
    vectors_path.write_text(json.dumps(payload), encoding="utf-8")

    rc = sync_agi_params.main(["--check", "--root", str(repo)])
    assert rc == 1
    assert "validate_neural_cert" in capsys.readouterr().err


def test_check_fails_when_exported_validator_has_empty_golden_vectors(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = _stage_minimal_repo(tmp_path)
    vectors_path = repo / sync_agi_params.LEAN_VECTORS_REL
    payload = json.loads(vectors_path.read_text(encoding="utf-8"))
    payload["validate_neural_cert"] = []
    vectors_path.write_text(json.dumps(payload), encoding="utf-8")

    rc = sync_agi_params.main(["--check", "--root", str(repo)])
    assert rc == 1
    assert "validate_neural_cert" in capsys.readouterr().err


FORMAL_SCRIPTS_F01: tuple[str, ...] = (
    "audit_lean_soundness.py",
    "check_agievm_seams_parity.py",
    "check_assurance_case_graph.py",
    "check_lean_bridge_verdict_parity.py",
    "check_lean_ci_coverage.py",
    "package_formal_bundle.py",
    "sync_agi_params.py",
    "sync_params.py",
    "sync_zeno_params.py",
)


def _has_literal_allow_nan_false(call: ast.Call) -> bool:
    for kw in call.keywords:
        if kw.arg == "allow_nan":
            return isinstance(kw.value, ast.Constant) and kw.value.value is False
    return False


def _find_f01_json_ast_violations(source: str, script_name: str) -> list[str]:
    """Inspeciona AST Python e sinaliza `json.load`/`loads` diretos e `dump`/`dumps` sem `allow_nan=False`."""
    tree = ast.parse(source, filename=script_name)

    json_aliases: set[str] = set()
    direct_load_aliases: set[str] = set()
    direct_dump_aliases: set[str] = set()

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "json":
                    json_aliases.add(alias.asname or alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module == "json":
            for alias in node.names:
                local_name = alias.asname or alias.name
                if alias.name in ("load", "loads"):
                    direct_load_aliases.add(local_name)
                elif alias.name in ("dump", "dumps"):
                    direct_dump_aliases.add(local_name)

    violations: list[str] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if (
            isinstance(func, ast.Attribute)
            and isinstance(func.value, ast.Name)
            and func.value.id in json_aliases
        ):
            if func.attr in ("load", "loads"):
                violations.append(
                    f"{script_name}:{node.lineno}: chamada direta proibida "
                    f"{func.value.id}.{func.attr}()"
                )
            elif func.attr in ("dump", "dumps") and not _has_literal_allow_nan_false(node):
                violations.append(
                    f"{script_name}:{node.lineno}: {func.value.id}.{func.attr}() "
                    "sem allow_nan=False literal (use strict_json_f01.dumps_strict_json)"
                )
        elif isinstance(func, ast.Name):
            if func.id in direct_load_aliases:
                violations.append(
                    f"{script_name}:{node.lineno}: chamada direta proibida {func.id}()"
                )
            elif func.id in direct_dump_aliases and not _has_literal_allow_nan_false(node):
                violations.append(
                    f"{script_name}:{node.lineno}: {func.id}() sem allow_nan=False literal"
                )
    return violations


def _inject_before_closing_brace(raw_json: str, fragment: str) -> str:
    idx = raw_json.rfind("}")
    assert idx != -1
    return f"{raw_json[:idx]}, {fragment}{raw_json[idx:]}"


class SyncAgiParamsTests(unittest.TestCase):
    def test_formal_scripts_ast_forbids_direct_json_load_and_non_strict_dumps(self) -> None:
        # Anti-vacuidade: o detector deve flagrar chamadas diretas via módulo, alias ou import direto.
        self.assertTrue(
            _find_f01_json_ast_violations("import json\nx = json.loads(raw)\n", "<synthetic>")
        )
        self.assertTrue(
            _find_f01_json_ast_violations("import json\nx = json.load(fp)\n", "<synthetic>")
        )
        self.assertTrue(
            _find_f01_json_ast_violations("import json as j\nx = j.loads(raw)\n", "<synthetic>")
        )
        self.assertTrue(
            _find_f01_json_ast_violations(
                "from json import loads as jl\nx = jl(raw)\n", "<synthetic>"
            )
        )
        self.assertTrue(
            _find_f01_json_ast_violations("import json\nx = json.dumps(obj)\n", "<synthetic>")
        )
        self.assertEqual(
            _find_f01_json_ast_violations(
                "from strict_json_f01 import dumps_strict_json, parse_strict_json\n"
                "x = parse_strict_json(raw)\ny = dumps_strict_json(x)\n",
                "<synthetic>",
            ),
            [],
        )

        self.assertEqual(len(FORMAL_SCRIPTS_F01), 9)
        violations: list[str] = []
        for script_name in FORMAL_SCRIPTS_F01:
            script_path = SCRIPTS_DIR / script_name
            self.assertTrue(script_path.is_file(), f"Script formal ausente: {script_path}")
            violations.extend(
                _find_f01_json_ast_violations(
                    script_path.read_text(encoding="utf-8"),
                    script_name,
                )
            )

        self.assertEqual(
            violations,
            [],
            "Scripts formais violam o contrato F0.1 (strict_json_f01):\n" + "\n".join(violations),
        )

    def test_strict_json_f01_parse_float_and_dumps_reject_nan(self) -> None:
        parsed = parse_strict_json('{"v": 0.6180339}', parse_float=Decimal)
        self.assertIsInstance(parsed["v"], Decimal)
        self.assertEqual(parsed["v"], Decimal("0.6180339"))

        self.assertEqual(
            strict_json_f01.dumps_strict_json({"b": 1, "a": 2}, sort_keys=True),
            '{"a": 2, "b": 1}',
        )
        for bad_val in (float("nan"), float("inf"), float("-inf")):
            with self.assertRaises(StrictJsonError):
                strict_json_f01.dumps_strict_json({"x": bad_val})
        with self.assertRaises(StrictJsonError):
            strict_json_f01.dumps_strict_json({"x": 1}, allow_nan=True)

    def test_sync_agi_and_zeno_reject_duplicate_keys_nfc_and_nan(self) -> None:
        base_agi_params = (ROOT / sync_agi_params.MANIFEST_REL).read_text(encoding="utf-8")
        base_abi = (ROOT / sync_agi_params.ABI_MANIFEST_REL).read_text(encoding="utf-8")
        base_vectors = (ROOT / sync_agi_params.LEAN_VECTORS_REL).read_text(encoding="utf-8")
        base_zeno = (ROOT / sync_zeno_params.MANIFEST_REL).read_text(encoding="utf-8")
        valid_abi = sync_agi_params.load_abi_manifest(ROOT / sync_agi_params.ABI_MANIFEST_REL)

        f01_cases = (
            ("duplicate_key", None, "duplicada"),
            ("nfc_collision", '"caf\\u00e9": 1, "cafe\\u0301": 2', "NFC"),
            ("nan_constant", '"f01_probe": NaN', "constante JSON"),
            ("infinity_constant", '"f01_probe": Infinity', "constante JSON"),
            ("neg_infinity_constant", '"f01_probe": -Infinity', "constante JSON"),
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)

            for case_name, fragment, pattern in f01_cases:
                with self.subTest(target="sync_agi_params.load_manifest", case=case_name):
                    frag = '"safety_floor": 0.8' if fragment is None else fragment
                    manifest_path = tmp / f"agi_params_{case_name}.json"
                    manifest_path.write_text(
                        _inject_before_closing_brace(base_agi_params, frag),
                        encoding="utf-8",
                    )
                    with self.assertRaisesRegex(StrictJsonError, pattern):
                        sync_agi_params.load_manifest(manifest_path)

                with self.subTest(target="sync_agi_params.load_abi_manifest", case=case_name):
                    frag = '"fixed_point_scale": 1000000' if fragment is None else fragment
                    abi_path = tmp / f"abi_{case_name}.json"
                    abi_path.write_text(
                        _inject_before_closing_brace(base_abi, frag),
                        encoding="utf-8",
                    )
                    with self.assertRaisesRegex(StrictJsonError, pattern):
                        sync_agi_params.load_abi_manifest(abi_path)

                with self.subTest(
                    target="sync_agi_params.check_golden_vectors_coverage", case=case_name
                ):
                    frag = (
                        '"schema_version": "arkhe-agi-kernel-vectors-v1"'
                        if fragment is None
                        else fragment
                    )
                    case_root = tmp / f"vectors_root_{case_name}"
                    vec_path = case_root / sync_agi_params.LEAN_VECTORS_REL
                    vec_path.parent.mkdir(parents=True, exist_ok=True)
                    vec_path.write_text(
                        _inject_before_closing_brace(base_vectors, frag),
                        encoding="utf-8",
                    )
                    errors = sync_agi_params.check_golden_vectors_coverage(case_root, valid_abi)
                    self.assertTrue(
                        errors,
                        f"check_golden_vectors_coverage aceitou payload F0.1 inválido ({case_name})",
                    )
                    self.assertRegex("\n".join(errors), pattern)

                with self.subTest(target="sync_zeno_params.load_manifest", case=case_name):
                    frag = '"target_ratio": 0.618033988749895' if fragment is None else fragment
                    zeno_path = tmp / f"zeno_params_{case_name}.json"
                    zeno_path.write_text(
                        _inject_before_closing_brace(base_zeno, frag),
                        encoding="utf-8",
                    )
                    with self.assertRaisesRegex(StrictJsonError, pattern):
                        sync_zeno_params.load_manifest(zeno_path)
