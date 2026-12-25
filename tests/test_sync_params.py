"""Testes do executor unificado sync_params.py e da auditoria de matriz C no CI."""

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

import run_governance_c_matrix  # noqa: E402
import sync_agi_params  # noqa: E402
import sync_params  # noqa: E402
import sync_zeno_params  # noqa: E402


def _stage_full_workspace(tmp_path: Path) -> Path:
    """Copia manifestos, artefatos gerados e consumidores declarados para um diretório temporário."""
    rel_files = [
        sync_zeno_params.MANIFEST_REL,
        sync_zeno_params.RUST_MODULE_REL,
        sync_zeno_params.LEAN_MODULE_REL,
        sync_zeno_params.RUST_ZENO_LIB_REL,
        sync_zeno_params.RUST_OBSERVADOR_LIB_REL,
        sync_zeno_params.LEAN_PERCOLATION_REL,
        sync_agi_params.MANIFEST_REL,
        sync_agi_params.ABI_MANIFEST_REL,
        sync_agi_params.LEAN_MODULE_REL,
        sync_params.LEAN_KERNEL_MODULE_REL,
        sync_agi_params.PYTHON_ABI_MODULE_REL,
        sync_agi_params.PYTHON_AGI_VALIDATORS_REL,
        sync_agi_params.RUST_MODULE_REL,
        sync_agi_params.LEAN_AGI_REL,
        sync_params.LEAN_KERNEL_AGI_REL,
        sync_agi_params.LEAN_VECTORS_REL,
        sync_agi_params.LEAN_LAKEFILE_REL,
        sync_agi_params.LEAN_VECTORS_REL,
        Path("lean-llm-agi/agi_validators.h"),
        Path("lean-llm-agi/lean-toolchain"),
        sync_params.BUILD_MANIFEST_REL,
        sync_agi_params.LEAN_VECTORS_REL,
        sync_agi_params.RUST_LIB_REL,
        sync_agi_params.RUST_VERIFIER_REL,
        sync_agi_params.RUST_ROLLBACK_REL,
    ]
    for rel in rel_files:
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


def test_repo_unified_sync_and_wrappers_pass() -> None:
    assert sync_params.main(["--check", "--skip-external-rsi", "--root", str(ROOT)]) == 0
    assert sync_zeno_params.main(["--check", "--root", str(ROOT)]) == 0
    assert sync_agi_params.main(["--check", "--skip-external-rsi", "--root", str(ROOT)]) == 0


def test_sync_params_fails_closed_when_external_rsi_missing(tmp_path: Path) -> None:
    """Regressão: sem --skip-external-rsi, sync_params.py --check deve falhar fechado quando arkhe-rsi-jax/ está ausente."""
    ws = _stage_full_workspace(tmp_path)
    shutil.rmtree(ws / "arkhe-rsi-jax")

    # Falha fechada por padrão quando arkhe-rsi-jax/ está ausente
    assert sync_params.main(["--check", "--root", str(ws)]) == 1
    assert sync_agi_params.main(["--check", "--root", str(ws)]) == 1

    # Opt-in explícito permite verificação local sem arkhe-rsi-jax/
    assert sync_params.main(["--check", "--skip-external-rsi", "--root", str(ws)]) == 0
    assert sync_agi_params.main(["--check", "--skip-external-rsi", "--root", str(ws)]) == 0

    # No repositório real (sem arkhe-rsi-jax/), o padrão também deve falhar fechado
    if not (ROOT / "arkhe-rsi-jax").exists():
        assert sync_params.main(["--check", "--root", str(ROOT)]) == 1


def test_render_agi_kernel_params_lean_matches_strict_kernel_semantics() -> None:
    params = sync_agi_params.load_manifest(ROOT / sync_agi_params.MANIFEST_REL)
    rendered_lean = sync_params.render_agi_kernel_params_lean(params)
    rendered_header = sync_params.render_agi_validators_h(params)
    assert "def CONTRACTION_FACTOR_NAT : Nat := 900000" in rendered_lean
    assert "def MAX_SAFETY_DROP_NAT : Nat := 50000" in rendered_lean
    assert "def MAX_UTILITY_DROP_NAT : Nat := 50000" in rendered_lean
    assert "def MAX_SPECTRAL_NORM_NAT : Nat := 2510000" in rendered_lean
    assert "def MAX_LIPSCHITZ_BOUND_NAT : Nat := 10000000" in rendered_lean
    assert "def MAX_IBP_RADIUS_NAT : Nat := 500000" in rendered_lean
    assert "def MAX_META_DRIFT_NAT : Nat := 5000000" in rendered_lean
    assert "#define ARKHE_AGI_CONTRACTION_FACTOR_E6    900000ULL" in rendered_header
    assert "#define ARKHE_AGI_MAX_SAFETY_DROP_E6       50000ULL" in rendered_header
    assert "#define ARKHE_AGI_MAX_UTILITY_DROP_E6      50000ULL" in rendered_header
    assert "#define ARKHE_AGI_MAX_SPECTRAL_NORM_E6     2510000ULL" in rendered_header
    assert "#define ARKHE_AGI_MAX_LIPSCHITZ_BOUND_E6   10000000ULL" in rendered_header
    assert "#define ARKHE_AGI_MAX_IBP_RADIUS_E6        500000ULL" in rendered_header
    assert "#define ARKHE_AGI_MAX_META_DRIFT_E6        5000000ULL" in rendered_header


def test_generate_and_check_roundtrip_updates_build_manifest(tmp_path: Path) -> None:
    ws = _stage_full_workspace(tmp_path)
    agi_manifest = ws / sync_agi_params.MANIFEST_REL
    data = json.loads(agi_manifest.read_text(encoding="utf-8"))
    data["safety_floor"] = 0.84
    data["kernel_contraction_factor"] = 0.92
    data["kernel_max_safety_drop"] = 0.04
    data["kernel_max_utility_drop"] = 0.03
    agi_manifest.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")

    assert sync_params.main(["--check", "--root", str(ws)]) == 1
    assert sync_params.main(["--generate", "--root", str(ws)]) == 0
    assert sync_params.main(["--check", "--root", str(ws)]) == 0
    assert sync_agi_params.main(["--check", "--root", str(ws)]) == 0

    header_text = (ws / sync_params.AGI_C_HEADER_REL).read_text(encoding="utf-8")
    assert "#define ARKHE_AGI_SAFETY_THRESHOLD_E6      840000ULL" in header_text
    assert "#define ARKHE_AGI_CONTRACTION_FACTOR_E6    920000ULL" in header_text
    assert "#define ARKHE_AGI_MAX_SAFETY_DROP_E6       40000ULL" in header_text
    assert "#define ARKHE_AGI_MAX_UTILITY_DROP_E6      30000ULL" in header_text

    kernel_text = (ws / sync_params.LEAN_KERNEL_MODULE_REL).read_text(encoding="utf-8")
    assert "def CONTRACTION_FACTOR_NAT : Nat := 920000" in kernel_text
    assert "def MAX_SAFETY_DROP_NAT : Nat := 40000" in kernel_text
    assert "def MAX_UTILITY_DROP_NAT : Nat := 30000" in kernel_text

    # Executar sync_agi_params.py --generate deve produzir exatamente os mesmos artefatos
    expected_manifest = (ws / sync_params.BUILD_MANIFEST_REL).read_text(encoding="utf-8")
    assert sync_agi_params.main(["--generate", "--root", str(ws)]) == 0
    assert (ws / sync_params.LEAN_KERNEL_MODULE_REL).read_text(encoding="utf-8") == kernel_text
    assert (ws / sync_params.AGI_C_HEADER_REL).read_text(encoding="utf-8") == header_text
    assert (ws / sync_params.BUILD_MANIFEST_REL).read_text(encoding="utf-8") == expected_manifest
    assert sync_params.main(["--check", "--root", str(ws)]) == 0


@pytest.mark.parametrize(
    "target_rel",
    [
        sync_zeno_params.RUST_MODULE_REL,
        sync_zeno_params.LEAN_MODULE_REL,
        sync_agi_params.LEAN_MODULE_REL,
        sync_params.LEAN_KERNEL_MODULE_REL,
        sync_params.AGI_C_HEADER_REL,
        sync_agi_params.PYTHON_MODULE_REL,
        sync_agi_params.PYTHON_ABI_MODULE_REL,
        sync_agi_params.RUST_MODULE_REL,
        sync_agi_params.RUST_ABI_MODULE_REL,
    ],
)
def test_manual_edit_in_any_generated_artifact_fails_check(
    tmp_path: Path, target_rel: Path
) -> None:
    ws = _stage_full_workspace(tmp_path)
    target = ws / target_rel
    target.write_text(target.read_text(encoding="utf-8") + "\n/* drift */\n", encoding="utf-8")
    assert sync_params.main(["--check", "--root", str(ws)]) == 1
    if target_rel == sync_params.AGI_C_HEADER_REL:
        assert sync_agi_params.main(["--check", "--root", str(ws)]) == 1


@pytest.mark.parametrize(
    "source_key",
    ["AGIKernelParams.lean", "agi_validators.h", "lakefile.toml"],
)
def test_tampered_build_manifest_hash_fails_check(tmp_path: Path, source_key: str) -> None:
    ws = _stage_full_workspace(tmp_path)
    bm_path = ws / sync_params.BUILD_MANIFEST_REL
    data = json.loads(bm_path.read_text(encoding="utf-8"))
    data["sources"][source_key]["sha256"] = "0" * 64
    bm_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    assert sync_params.main(["--check", "--root", str(ws)]) == 1
    assert sync_agi_params.main(["--check", "--root", str(ws)]) == 1


def test_explicit_kernel_keys_tune_independently_of_perturbation_and_step_delta(
    tmp_path: Path,
) -> None:
    ws = _stage_full_workspace(tmp_path)
    agi_manifest = ws / sync_agi_params.MANIFEST_REL
    data = json.loads(agi_manifest.read_text(encoding="utf-8"))
    data["kernel_contraction_factor"] = 0.95
    data["kernel_max_safety_drop"] = 0.04
    data["kernel_max_utility_drop"] = 0.03
    agi_manifest.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")

    assert sync_params.main(["--check", "--root", str(ws)]) == 1
    assert sync_params.main(["--generate", "--root", str(ws)]) == 0
    assert sync_params.main(["--check", "--root", str(ws)]) == 0
    assert sync_agi_params.main(["--check", "--root", str(ws)]) == 0

    kernel_lean = (ws / sync_params.LEAN_KERNEL_MODULE_REL).read_text(encoding="utf-8")
    assert "def CONTRACTION_FACTOR_NAT : Nat := 950000" in kernel_lean
    assert "def MAX_SAFETY_DROP_NAT : Nat := 40000" in kernel_lean
    assert "def MAX_UTILITY_DROP_NAT : Nat := 30000" in kernel_lean
    assert "def MAX_PERTURBATION_RADIUS_NAT : Nat := 50000" in kernel_lean
    assert "def MAX_CAPABILITY_STEP_NAT : Nat := 100000" in kernel_lean

    c_header = (ws / sync_params.AGI_VALIDATORS_H_REL).read_text(encoding="utf-8")
    assert "#define ARKHE_AGI_CONTRACTION_FACTOR_E6    950000ULL" in c_header
    assert "#define ARKHE_AGI_MAX_SAFETY_DROP_E6       40000ULL" in c_header
    assert "#define ARKHE_AGI_MAX_UTILITY_DROP_E6      30000ULL" in c_header
    assert "#define ARKHE_AGI_MAX_PERTURBATION_RAD_E6  50000ULL" in c_header


@pytest.mark.parametrize(
    ("consumer_rel", "needle"),
    [
        (sync_zeno_params.RUST_OBSERVADOR_LIB_REL, "ZENO_VETO_THRESHOLD"),
        (sync_zeno_params.RUST_ZENO_LIB_REL, "pub mod zeno_params;"),
        (sync_zeno_params.LEAN_PERCOLATION_REL, "import ZenoParams"),
        (sync_agi_params.LEAN_AGI_REL, "import AGIParams"),
        (sync_params.LEAN_KERNEL_AGI_REL, "import AGIKernelParams"),
        (sync_agi_params.LEAN_NEURAL_ABSTRACTION_REL, "import AGIParams"),
        (sync_agi_params.LEAN_NEURAL_ABSTRACTION_REL, "AGIKernelParams.MAX_SPECTRAL_NORM_NAT"),
        (sync_agi_params.LEAN_LAKEFILE_REL, 'name = "AGIKernelParams"'),
        (sync_agi_params.PYTHON_VALIDATOR_REL, "import agi_params"),
        (sync_agi_params.PYTHON_SMT_AUDIT_REL, "import agi_params"),
        (sync_agi_params.PYTHON_SMT_AUDIT_REL, "agi_params.MAX_IBP_RADIUS"),
        (sync_agi_params.PYTHON_NEURAL_CERT_REL, "import agi_params"),
        (sync_agi_params.PYTHON_NEURAL_CERT_REL, "agi_params.MAX_IBP_RADIUS_E6"),
        (sync_agi_params.RUST_LIB_REL, "pub mod agi_params;"),
    ],
)
def test_missing_wiring_fails_deterministically(
    tmp_path: Path, consumer_rel: Path, needle: str
) -> None:
    ws = _stage_full_workspace(tmp_path)
    consumer = ws / consumer_rel
    content = consumer.read_text(encoding="utf-8")
    assert needle in content
    consumer.write_text(content.replace(needle, ""), encoding="utf-8")
    assert sync_params.main(["--check", "--root", str(ws)]) == 1


def test_wiring_rules_cover_neural_certificate_consumers_and_registry_parity() -> None:
    wired_consumers = {
        rule.consumer_rel for rule in sync_params.WIRING_RULES if rule.scope == "agi"
    }
    assert sync_agi_params.LEAN_NEURAL_ABSTRACTION_REL in wired_consumers
    assert sync_agi_params.PYTHON_SMT_AUDIT_REL in wired_consumers
    assert sync_agi_params.PYTHON_NEURAL_CERT_REL in wired_consumers

    params = sync_agi_params.load_manifest(ROOT / sync_agi_params.MANIFEST_REL)
    assert tuple(params.keys()) == tuple(spec.key for spec in sync_agi_params.PARAM_REGISTRY)
    expected_targets_skip_rsi = 5 + int(sync_params._has_local_rust_lean_bridge(ROOT))
    targets = sync_params.build_targets(ROOT, scope="agi")
    assert len(targets) == expected_targets_skip_rsi + 1
    targets_skip_rsi = sync_params.build_targets(ROOT, scope="agi", skip_external_rsi=True)
    assert len(targets_skip_rsi) == expected_targets_skip_rsi


def test_rsi_package_root_validates_external_package_and_fails_closed_when_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ws = _stage_full_workspace(tmp_path / "repo")
    # Move o pacote RSI para fora do repositório para simular arkhe-chain/python/packages/arkhe-rsi-jax
    external_rsi = tmp_path / "external_arkhe_rsi_jax"
    shutil.move(str(ws / "arkhe-rsi-jax"), str(external_rsi))

    # 1. Com --rsi-package-root apontando para pacote válido externo: deve passar
    assert (
        sync_params.main(["--check", "--root", str(ws), "--rsi-package-root", str(external_rsi)])
        == 0
    )

    # 2. Com --rsi-package-root apontando para diretório inexistente: falha fechada
    missing_rsi = tmp_path / "missing_arkhe_rsi_jax"
    assert (
        sync_params.main(["--check", "--root", str(ws), "--rsi-package-root", str(missing_rsi)])
        == 1
    )

    # 3. Com --require-rsi ou ARKHE_REQUIRE_RSI_SYNC=1 e sem pacote local: falha fechada
    assert sync_params.main(["--check", "--root", str(ws), "--require-rsi"]) == 1
    monkeypatch.setenv("ARKHE_REQUIRE_RSI_SYNC", "1")
    assert sync_params.main(["--check", "--root", str(ws)]) == 1
    monkeypatch.delenv("ARKHE_REQUIRE_RSI_SYNC", raising=False)

    # 4. Se um consumidor RSI obrigatório estiver ausente no --rsi-package-root: falha fechada
    (external_rsi / "smt_tanh_audit.py").unlink()
    assert (
        sync_params.main(["--check", "--root", str(ws), "--rsi-package-root", str(external_rsi)])
        == 1
    )


def test_governance_lean_workflow_monitors_lakefile_and_build_manifest() -> None:
    """Garante que governance-lean.yml dispara em alterações de lakefile.toml e build-manifest.json."""
    workflow_path = ROOT / run_governance_c_matrix.WORKFLOW_REL
    sections = run_governance_c_matrix._extract_workflow_paths(
        workflow_path.read_text(encoding="utf-8")
    )
    expected_paths = (
        sync_agi_params.LEAN_LAKEFILE_REL.as_posix(),
        sync_params.BUILD_MANIFEST_REL.as_posix(),
    )
    for event_name in ("push", "pull_request"):
        for expected in expected_paths:
            assert expected in sections[event_name], (
                f"{expected} ausente em {event_name}.paths de {run_governance_c_matrix.WORKFLOW_REL}"
            )


def test_build_manifest_rejects_unknown_fields_and_nan(tmp_path: Path) -> None:
    """Fail-closed F0.1/F0.2: build-manifest.json rejeita chaves desconhecidas, placeholders e NaN."""
    # 1. Chave extra na raiz deve falhar fechado.
    ws_top = _stage_full_workspace(tmp_path / "unknown_top")
    bm_top = ws_top / sync_params.BUILD_MANIFEST_REL
    data = json.loads(bm_top.read_text(encoding="utf-8"))
    data["unexpected_root_key"] = 42
    bm_top.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    errors_top = sync_params.check_build_manifest_hashes(ws_top)
    assert any("unexpected_root_key" in err for err in errors_top), errors_top
    assert sync_params.main(["--check", "--root", str(ws_top)]) == 1

    # 2. Chave extra em entrada de sources deve falhar fechado.
    ws_src = _stage_full_workspace(tmp_path / "unknown_source_key")
    bm_src = ws_src / sync_params.BUILD_MANIFEST_REL
    data_src = json.loads(bm_src.read_text(encoding="utf-8"))
    data_src["sources"]["AGIKernelParams.lean"]["extra_source_key"] = "rogue"
    bm_src.write_text(json.dumps(data_src, indent=2) + "\n", encoding="utf-8")
    errors_src = sync_params.check_build_manifest_hashes(ws_src)
    assert any("extra_source_key" in err for err in errors_src), errors_src
    assert sync_params.main(["--check", "--root", str(ws_src)]) == 1

    # 3. Placeholder em campo string do manifesto deve falhar fechado.
    ws_ph = _stage_full_workspace(tmp_path / "placeholder")
    bm_ph = ws_ph / sync_params.BUILD_MANIFEST_REL
    data_ph = json.loads(bm_ph.read_text(encoding="utf-8"))
    data_ph["lean_toolchain"] = "TODO: fix version"
    bm_ph.write_text(json.dumps(data_ph, indent=2) + "\n", encoding="utf-8")
    errors_ph = sync_params.check_build_manifest_hashes(ws_ph)
    assert any("TODO" in err for err in errors_ph), errors_ph
    assert sync_params.main(["--check", "--root", str(ws_ph)]) == 1

    # 4. Constante JSON não padronizada (NaN) deve falhar fechado.
    ws_nan = _stage_full_workspace(tmp_path / "nan_constant")
    bm_nan = ws_nan / sync_params.BUILD_MANIFEST_REL
    raw_valid = bm_nan.read_text(encoding="utf-8")
    raw_nan = raw_valid.replace('"schema_version": 1,', '"schema_version": 1, "bad_num": NaN,', 1)
    assert raw_nan != raw_valid
    bm_nan.write_text(raw_nan, encoding="utf-8")
    errors_nan = sync_params.check_build_manifest_hashes(ws_nan)
    assert any("NaN" in err for err in errors_nan), errors_nan
    assert sync_params.main(["--check", "--root", str(ws_nan)]) == 1


def test_build_manifest_rejects_duplicate_keys_nfc_collision_and_infinity(
    tmp_path: Path,
) -> None:
    """Fail-closed F0.1: build-manifest.json rejeita chaves duplicadas, colisão NFC e Infinity/-Infinity."""
    # 1. Chaves duplicadas (sobrescrita silenciosa bloqueada).
    ws_dup = _stage_full_workspace(tmp_path / "duplicate_keys")
    bm_dup = ws_dup / sync_params.BUILD_MANIFEST_REL
    raw_valid = bm_dup.read_text(encoding="utf-8")
    raw_dup = raw_valid.replace(
        '"schema_version": 1,',
        '"schema_version": 999,\n  "schema_version": 1,',
        1,
    )
    assert raw_dup != raw_valid
    bm_dup.write_text(raw_dup, encoding="utf-8")
    errors_dup = sync_params.check_build_manifest_hashes(ws_dup)
    assert any("duplicada" in err and "schema_version" in err for err in errors_dup), errors_dup
    assert sync_params.main(["--check", "--root", str(ws_dup)]) == 1

    # 2. Colisão NFC de chaves JSON (`chave\u00e9` vs `chavee\u0301`).
    ws_nfc = _stage_full_workspace(tmp_path / "nfc_collision")
    bm_nfc = ws_nfc / sync_params.BUILD_MANIFEST_REL
    raw_nfc = raw_valid.replace(
        '"schema_version": 1,',
        '"schema_version": 1, "chave\\u00e9": 1, "chavee\\u0301": 2,',
        1,
    )
    assert raw_nfc != raw_valid
    bm_nfc.write_text(raw_nfc, encoding="utf-8")
    errors_nfc = sync_params.check_build_manifest_hashes(ws_nfc)
    assert any("NFC" in err for err in errors_nfc), errors_nfc
    assert sync_params.main(["--check", "--root", str(ws_nfc)]) == 1

    # 3. Constantes Infinity e -Infinity rejeitadas.
    for token in ("Infinity", "-Infinity"):
        ws_inf = _stage_full_workspace(tmp_path / f"const_{token}")
        bm_inf = ws_inf / sync_params.BUILD_MANIFEST_REL
        raw_inf = raw_valid.replace(
            '"schema_version": 1,',
            f'"schema_version": 1, "bad_const": {token},',
            1,
        )
        bm_inf.write_text(raw_inf, encoding="utf-8")
        errors_inf = sync_params.check_build_manifest_hashes(ws_inf)
        assert any(token in err for err in errors_inf), errors_inf
        assert sync_params.main(["--check", "--root", str(ws_inf)]) == 1
