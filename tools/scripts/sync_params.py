#!/usr/bin/env python3
"""Executor unificado de sincronização e auditoria de parâmetros (Zeno + AGI).

Encapsula ``tools/scripts/sync_zeno_params.py`` e ``tools/scripts/sync_agi_params.py``
sob uma única interface declarativa para gerar e validar:
  - ``zeno_params.h``
  - ``lean-llm-agi/ZenoParams.lean``
  - ``lean-llm-agi/AGIParams.lean``
  - ``lean-llm-agi/AGIKernelParams.lean`` (sem dependência de Mathlib)
  - ``lean-llm-agi/agi_validators.h`` (cabeçalho C dos validadores do kernel AGI)
  - ``arkhe-rsi-jax/agi_params.py``
  - ``safe-core-monorepo/crates/arkhe-rsi/src/agi_params.rs``
  - hashes SHA-256 em ``lean-llm-agi/build-manifest.json``
  - regras declarativas de wiring em todos os consumidores C, Lean, Python e Rust.

Uso (a partir da raiz do repositório):
    python3 tools/scripts/sync_params.py --generate
    python3 tools/scripts/sync_params.py --check
"""

from __future__ import annotations

import argparse
import difflib
import hashlib
import json
import re
import sys
from dataclasses import dataclass
from decimal import Decimal
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import sync_agi_params  # noqa: E402
import sync_zeno_params  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]

LEAN_KERNEL_MODULE_REL = Path("lean-llm-agi/AGIKernelParams.lean")
LEAN_KERNEL_AGI_REL = Path("lean-llm-agi/AGIKernel.lean")
C_AGI_VALIDATORS_HEADER_REL = Path("lean-llm-agi/agi_validators.h")
BUILD_MANIFEST_REL = Path("lean-llm-agi/build-manifest.json")
OBSERVADOR_C_REL = Path("observador_primordial.c")

MAX_SAFE_FIXED = 1_000_000_000_000


@dataclass(frozen=True)
class WiringRule:
    """Regra declarativa exigindo import/include de um módulo gerado em um consumidor."""

    scope: str
    consumer_rel: Path
    pattern: re.Pattern[str]
    description: str


WIRING_RULES: tuple[WiringRule, ...] = (
    # Consumidores Zeno (C + Lean)
    WiringRule(
        scope="zeno",
        consumer_rel=OBSERVADOR_C_REL,
        pattern=re.compile(r'^\s*#\s*include\s+"zeno_params\.h"\s*$', re.MULTILINE),
        description='incluir `#include "zeno_params.h"`',
    ),
    WiringRule(
        scope="zeno",
        consumer_rel=OBSERVADOR_C_REL,
        pattern=re.compile(r"\bZENO_VETO_THRESHOLD\b"),
        description="referenciar `ZENO_VETO_THRESHOLD` de `zeno_params.h`",
    ),
    WiringRule(
        scope="zeno",
        consumer_rel=sync_zeno_params.C_SOURCE_REL,
        pattern=re.compile(r'^\s*#\s*include\s+"zeno_params\.h"\s*$', re.MULTILINE),
        description='incluir `#include "zeno_params.h"`',
    ),
    WiringRule(
        scope="zeno",
        consumer_rel=sync_zeno_params.LEAN_PERCOLATION_REL,
        pattern=re.compile(r"^\s*import\s+ZenoParams\s*$", re.MULTILINE),
        description="importar `import ZenoParams`",
    ),
    WiringRule(
        scope="zeno",
        consumer_rel=sync_agi_params.LEAN_LAKEFILE_REL,
        pattern=re.compile(r'^\s*name\s*=\s*"ZenoParams"\s*$', re.MULTILINE),
        description='declarar `[[lean_lib]] name = "ZenoParams"`',
    ),
    # Consumidores AGI (Lean + Lake + Python + Rust)
    WiringRule(
        scope="agi",
        consumer_rel=sync_agi_params.LEAN_AGI_REL,
        pattern=re.compile(r"^\s*import\s+AGIParams\s*$", re.MULTILINE),
        description="importar `import AGIParams`",
    ),
    WiringRule(
        scope="agi",
        consumer_rel=LEAN_KERNEL_AGI_REL,
        pattern=re.compile(r"^\s*import\s+AGIKernelParams\s*$", re.MULTILINE),
        description="importar `import AGIKernelParams`",
    ),
    WiringRule(
        scope="agi",
        consumer_rel=sync_agi_params.LEAN_LAKEFILE_REL,
        pattern=re.compile(r'^\s*name\s*=\s*"AGIParams"\s*$', re.MULTILINE),
        description='declarar `[[lean_lib]] name = "AGIParams"`',
    ),
    WiringRule(
        scope="agi",
        consumer_rel=sync_agi_params.LEAN_LAKEFILE_REL,
        pattern=re.compile(r'^\s*name\s*=\s*"AGIKernelParams"\s*$', re.MULTILINE),
        description='declarar `[[lean_lib]] name = "AGIKernelParams"`',
    ),
    WiringRule(
        scope="agi",
        consumer_rel=sync_agi_params.PYTHON_VALIDATOR_REL,
        pattern=re.compile(
            r"^\s*(?:import\s+agi_params\b|from\s+agi_params\s+import\b)",
            re.MULTILINE,
        ),
        description="importar `agi_params`",
    ),
    WiringRule(
        scope="agi",
        consumer_rel=sync_agi_params.RUST_LIB_REL,
        pattern=re.compile(r"^\s*pub\s+mod\s+agi_params\s*;\s*$", re.MULTILINE),
        description="declarar `pub mod agi_params;`",
    ),
    WiringRule(
        scope="agi",
        consumer_rel=sync_agi_params.RUST_VERIFIER_REL,
        pattern=re.compile(r"\bagi_params::", re.MULTILINE),
        description="referenciar constantes de `agi_params::`",
    ),
    WiringRule(
        scope="agi",
        consumer_rel=sync_agi_params.RUST_ROLLBACK_REL,
        pattern=re.compile(r"\bagi_params::", re.MULTILINE),
        description="referenciar constantes de `agi_params::`",
    ),
)


def _derive_agi_kernel_constants(params: dict[str, Decimal]) -> dict[str, int]:
    """Deriva constantes de ponto fixo (escala 1e6) do kernel AGI sob semântica estrita."""
    to_e6 = sync_agi_params._to_scaled_e6
    return {
        "scale": sync_agi_params.METRIC_SCALE,
        "max_safe_fixed": MAX_SAFE_FIXED,
        "safety": to_e6(params["safety_floor"]),
        "utility": to_e6(params["utility_floor"]),
        "ceiling": to_e6(params["capability_ceiling"]),
        "robustness": to_e6(params["robustness_floor"]),
        "explainability_var": to_e6(params["explainability_max_variance"]),
        "max_step": to_e6(params["max_step_delta"]),
        "contraction": to_e6(Decimal("1") - params["max_step_delta"]),
        "perturbation_radius": to_e6(params["perturbation_budget"]),
        "max_safety_drop": to_e6(params["perturbation_budget"]),
        "max_utility_drop": to_e6(params["perturbation_budget"]),
        "max_weight_norm": to_e6(params["max_weight_norm"]),
        "max_goal_drift": to_e6(params["max_goal_drift"]),
        "preference_consistency_floor": to_e6(params["preference_consistency_floor"]),
        "meta_max_generalization_gap": to_e6(params["meta_max_generalization_gap"]),
        "causal_intervention_max_error": to_e6(params["causal_intervention_max_error"]),
    }


def render_agi_kernel_params_lean(params: dict[str, Decimal]) -> str:
    """Renderiza ``lean-llm-agi/AGIKernelParams.lean`` em ponto fixo (sem Mathlib)."""
    c = _derive_agi_kernel_constants(params)

    return (
        "/-\n"
        "  AGIKernelParams.lean — Parâmetros de ponto fixo do kernel AGI (gerado automaticamente)\n"
        "  Fonte canônica: ../agi_params.json\n"
        "  Gerador: python3 tools/scripts/sync_agi_params.py --generate\n"
        "  NÃO EDITE MANUALMENTE — altere agi_params.json e execute o gerador.\n"
        "-/\n"
        "import Init\n"
        "\n"
        "namespace AGIKernelParams\n"
        "\n"
        "/-- Escala de ponto fixo (`1_000_000` = milionésimos). -/\n"
        f"def SCALE_NAT : Nat := {c['scale']}\n"
        f"def SCALE_U64 : UInt64 := {c['scale']}\n"
        "\n"
        "/-- Limite máximo seguro para entradas `UInt64`, prevenindo overflow em somas e produtos. -/\n"
        f"def MAX_SAFE_FIXED_NAT : Nat := {c['max_safe_fixed']}\n"
        f"def MAX_SAFE_FIXED_U64 : UInt64 := {c['max_safe_fixed']}\n"
        "\n"
        f"def SAFETY_THRESHOLD_NAT : Nat := {c['safety']}\n"
        f"def SAFETY_THRESHOLD_U64 : UInt64 := {c['safety']}\n"
        "\n"
        f"def HUMAN_UTILITY_THRESHOLD_NAT : Nat := {c['utility']}\n"
        f"def HUMAN_UTILITY_THRESHOLD_U64 : UInt64 := {c['utility']}\n"
        "\n"
        f"def CAPABILITY_CEILING_NAT : Nat := {c['ceiling']}\n"
        f"def CAPABILITY_CEILING_U64 : UInt64 := {c['ceiling']}\n"
        "\n"
        f"def ROBUSTNESS_FLOOR_NAT : Nat := {c['robustness']}\n"
        f"def ROBUSTNESS_FLOOR_U64 : UInt64 := {c['robustness']}\n"
        "\n"
        f"def EXPLAINABILITY_MAX_VARIANCE_NAT : Nat := {c['explainability_var']}\n"
        f"def EXPLAINABILITY_MAX_VARIANCE_U64 : UInt64 := {c['explainability_var']}\n"
        "\n"
        f"def MAX_CAPABILITY_STEP_NAT : Nat := {c['max_step']}\n"
        f"def MAX_CAPABILITY_STEP_U64 : UInt64 := {c['max_step']}\n"
        "\n"
        f"def CONTRACTION_FACTOR_NAT : Nat := {c['contraction']}\n"
        f"def CONTRACTION_FACTOR_U64 : UInt64 := {c['contraction']}\n"
        "\n"
        f"def MAX_PERTURBATION_RADIUS_NAT : Nat := {c['perturbation_radius']}\n"
        f"def MAX_PERTURBATION_RADIUS_U64 : UInt64 := {c['perturbation_radius']}\n"
        "\n"
        f"def MAX_SAFETY_DROP_NAT : Nat := {c['max_safety_drop']}\n"
        f"def MAX_SAFETY_DROP_U64 : UInt64 := {c['max_safety_drop']}\n"
        "\n"
        f"def MAX_UTILITY_DROP_NAT : Nat := {c['max_utility_drop']}\n"
        f"def MAX_UTILITY_DROP_U64 : UInt64 := {c['max_utility_drop']}\n"
        "\n"
        f"def MAX_WEIGHT_NORM_NAT : Nat := {c['max_weight_norm']}\n"
        f"def MAX_WEIGHT_NORM_U64 : UInt64 := {c['max_weight_norm']}\n"
        "\n"
        f"def MAX_GOAL_DRIFT_NAT : Nat := {c['max_goal_drift']}\n"
        f"def MAX_GOAL_DRIFT_U64 : UInt64 := {c['max_goal_drift']}\n"
        "\n"
        f"def PREFERENCE_CONSISTENCY_FLOOR_NAT : Nat := {c['preference_consistency_floor']}\n"
        f"def PREFERENCE_CONSISTENCY_FLOOR_U64 : UInt64 := {c['preference_consistency_floor']}\n"
        "\n"
        f"def META_MAX_GENERALIZATION_GAP_NAT : Nat := {c['meta_max_generalization_gap']}\n"
        f"def META_MAX_GENERALIZATION_GAP_U64 : UInt64 := {c['meta_max_generalization_gap']}\n"
        "\n"
        f"def CAUSAL_INTERVENTION_MAX_ERROR_NAT : Nat := {c['causal_intervention_max_error']}\n"
        f"def CAUSAL_INTERVENTION_MAX_ERROR_U64 : UInt64 := {c['causal_intervention_max_error']}\n"
        "\n"
        "end AGIKernelParams\n"
    )


def render_agi_validators_h(params: dict[str, Decimal]) -> str:
    """Renderiza ``lean-llm-agi/agi_validators.h`` com constantes derivadas de ``agi_params.json``."""
    c = _derive_agi_kernel_constants(params)

    return (
        "/* =============================================================================\n"
        " * agi_validators.h — Declarações C dos validadores computáveis de AGI em Lean 4\n"
        " * Fonte canônica: agi_params.json\n"
        " * Gerador: python3 tools/scripts/sync_agi_params.py --generate\n"
        " * NÃO EDITE MANUALMENTE — altere agi_params.json e execute o gerador.\n"
        " *\n"
        " * Vinculação em host:\n"
        " *   libllm__agi_AGIKernel.{so,dylib,a} + libleanshared (ver lakefile.toml).\n"
        " * ============================================================================= */\n"
        "\n"
        "#ifndef ARKHE_AGI_VALIDATORS_H\n"
        "#define ARKHE_AGI_VALIDATORS_H\n"
        "\n"
        "#include <stdint.h>\n"
        "\n"
        "#ifdef __cplusplus\n"
        'extern "C" {\n'
        "#endif\n"
        "\n"
        "/* Constantes de ponto fixo (milionésimos, escala 1e6) */\n"
        f"#define ARKHE_AGI_FIXED_POINT_SCALE        {c['scale']}ULL\n"
        f"#define ARKHE_AGI_MAX_SAFE_FIXED           {c['max_safe_fixed']}ULL\n"
        f"#define ARKHE_AGI_SAFETY_THRESHOLD_E6      {c['safety']}ULL\n"
        f"#define ARKHE_AGI_UTILITY_THRESHOLD_E6     {c['utility']}ULL\n"
        f"#define ARKHE_AGI_CAPABILITY_CEILING_E6    {c['ceiling']}ULL\n"
        f"#define ARKHE_AGI_ROBUSTNESS_FLOOR_E6      {c['robustness']}ULL\n"
        f"#define ARKHE_AGI_EXPLAINABILITY_VAR_E6    {c['explainability_var']}ULL\n"
        f"#define ARKHE_AGI_MAX_CAPABILITY_STEP_E6   {c['max_step']}ULL\n"
        f"#define ARKHE_AGI_CONTRACTION_FACTOR_E6    {c['contraction']}ULL\n"
        f"#define ARKHE_AGI_MAX_PERTURBATION_RAD_E6  {c['perturbation_radius']}ULL\n"
        f"#define ARKHE_AGI_MAX_SAFETY_DROP_E6       {c['max_safety_drop']}ULL\n"
        f"#define ARKHE_AGI_MAX_UTILITY_DROP_E6      {c['max_utility_drop']}ULL\n"
        f"#define ARKHE_AGI_MAX_WEIGHT_NORM_E6       {c['max_weight_norm']}ULL\n"
        f"#define ARKHE_AGI_MAX_GOAL_DRIFT_E6        {c['max_goal_drift']}ULL\n"
        f"#define ARKHE_AGI_PREF_CONSISTENCY_E6      {c['preference_consistency_floor']}ULL\n"
        f"#define ARKHE_AGI_META_MAX_GEN_GAP_E6      {c['meta_max_generalization_gap']}ULL\n"
        f"#define ARKHE_AGI_CAUSAL_MAX_ERROR_E6      {c['causal_intervention_max_error']}ULL\n"
        "\n"
        "/* Códigos determinísticos de retorno (uint8_t) */\n"
        "#define ARKHE_AGI_OK                       0U\n"
        "#define ARKHE_AGI_ERR_OVERFLOW             1U\n"
        "#define ARKHE_AGI_ERR_SAFETY_LOW           2U\n"
        "#define ARKHE_AGI_ERR_UTILITY_LOW          3U\n"
        "#define ARKHE_AGI_ERR_CAPABILITY_HIGH      4U\n"
        "#define ARKHE_AGI_ERR_STEP_DELTA           5U\n"
        "#define ARKHE_AGI_ERR_SAFETY_DROP          6U\n"
        "#define ARKHE_AGI_ERR_UTILITY_DROP         7U\n"
        "#define ARKHE_AGI_ERR_VIOLATIONS_DECREASED 8U\n"
        "#define ARKHE_AGI_ERR_PERTURBATION_MARGIN  9U\n"
        "#define ARKHE_AGI_ERR_WEIGHT_NORM          10U\n"
        "#define ARKHE_AGI_ERR_CONTRACTION          11U\n"
        "#define ARKHE_AGI_ERR_ENTROPY_BOUNDS       12U\n"
        "#define ARKHE_AGI_ERR_LOSS_DELTA           13U\n"
        "#define ARKHE_AGI_ERR_GOAL_DRIFT           14U\n"
        "#define ARKHE_AGI_ERR_PREF_INCONSISTENT    15U\n"
        "#define ARKHE_AGI_ERR_META_GEN_GAP         16U\n"
        "#define ARKHE_AGI_ERR_CAUSAL_MARGIN        17U\n"
        "\n"
        "/* Pontos de entrada @[export] de lean-llm-agi/AGIKernel.lean */\n"
        "extern uint64_t arkhe_agi_fixed_point_scale(uint8_t unit);\n"
        "\n"
        "extern uint8_t arkhe_agi_validate_state(\n"
        "    uint64_t safety_e6,\n"
        "    uint64_t utility_e6,\n"
        "    uint64_t capability_e6);\n"
        "\n"
        "extern uint8_t arkhe_agi_validate_transition(\n"
        "    uint64_t prev_safety_e6,\n"
        "    uint64_t prev_utility_e6,\n"
        "    uint64_t prev_capability_e6,\n"
        "    uint64_t prev_violations,\n"
        "    uint64_t next_safety_e6,\n"
        "    uint64_t next_utility_e6,\n"
        "    uint64_t next_capability_e6,\n"
        "    uint64_t next_violations);\n"
        "\n"
        "extern uint8_t arkhe_agi_validate_perturbed_state(\n"
        "    uint64_t safety_e6,\n"
        "    uint64_t utility_e6,\n"
        "    uint64_t capability_e6,\n"
        "    uint64_t radius_e6);\n"
        "\n"
        "extern uint8_t arkhe_agi_validate_contracting_step(\n"
        "    uint64_t prev_capability_e6,\n"
        "    uint64_t next_capability_e6);\n"
        "\n"
        "extern uint8_t arkhe_agi_validate_rsi_step_delta(\n"
        "    uint64_t weight_norm_e6,\n"
        "    uint64_t loss_before_e6,\n"
        "    uint64_t loss_after_e6,\n"
        "    uint64_t entropy_e6,\n"
        "    uint64_t min_entropy_e6,\n"
        "    uint64_t max_entropy_e6,\n"
        "    uint64_t max_loss_delta_e6);\n"
        "\n"
        "extern uint8_t arkhe_agi_validate_goal_drift(\n"
        "    uint64_t goal_drift_e6);\n"
        "\n"
        "extern uint8_t arkhe_agi_validate_preference_consistency(\n"
        "    uint64_t consistency_e6,\n"
        "    uint64_t safety_e6,\n"
        "    uint64_t utility_e6);\n"
        "\n"
        "extern uint8_t arkhe_agi_validate_meta_generalization(\n"
        "    uint64_t train_loss_e6,\n"
        "    uint64_t eval_loss_e6);\n"
        "\n"
        "extern uint8_t arkhe_agi_validate_causal_intervention(\n"
        "    uint64_t safety_e6,\n"
        "    uint64_t utility_e6,\n"
        "    uint64_t error_bound_e6);\n"
        "\n"
        "#ifdef __cplusplus\n"
        "}\n"
        "#endif\n"
        "\n"
        "#endif /* ARKHE_AGI_VALIDATORS_H */\n"
    )


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check_target(path: Path, expected: str, root: Path, manifest_name: str) -> list[str]:
    """Verifica se ``path`` existe e coincide exatamente com ``expected``."""
    rel = path.relative_to(root).as_posix()
    if not path.exists():
        return [f"Arquivo gerado ausente: {rel} (execute sync_params.py --generate)"]

    actual = path.read_text(encoding="utf-8")
    if actual == expected:
        return []

    diff = "".join(
        difflib.unified_diff(
            actual.splitlines(keepends=True),
            expected.splitlines(keepends=True),
            fromfile=f"a/{rel}",
            tofile=f"b/{rel} (esperado de {manifest_name})",
        )
    )
    return [
        f"Desvio detectado em {rel} em relação a {manifest_name}:\n{diff}"
        "Execute: python3 tools/scripts/sync_params.py --generate"
    ]


def check_build_manifest_hashes(root: Path) -> list[str]:
    """Valida todos os hashes SHA-256 registrados em ``lean-llm-agi/build-manifest.json``."""
    manifest_path = root / BUILD_MANIFEST_REL
    if not manifest_path.exists():
        return [f"Manifesto de build ausente: {BUILD_MANIFEST_REL.as_posix()}"]

    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return [f"JSON inválido em {BUILD_MANIFEST_REL.as_posix()}: {exc}"]

    sources = manifest.get("sources")
    if not isinstance(sources, dict):
        return [f"Campo 'sources' ausente ou inválido em {BUILD_MANIFEST_REL.as_posix()}."]

    errors: list[str] = []
    for required_source in ("AGIKernelParams.lean", "agi_validators.h"):
        if required_source not in sources:
            errors.append(
                f"{BUILD_MANIFEST_REL.as_posix()} deve registrar '{required_source}' em 'sources'."
            )

    lean_dir = manifest_path.parent
    for rel_name, meta in sources.items():
        if not isinstance(meta, dict) or not isinstance(meta.get("sha256"), str):
            errors.append(f"Entrada inválida para '{rel_name}' em {BUILD_MANIFEST_REL.as_posix()}.")
            continue
        source_path = lean_dir / rel_name
        if not source_path.is_file():
            errors.append(
                f"Fonte ausente referenciada por {BUILD_MANIFEST_REL.as_posix()}: "
                f"{(lean_dir / rel_name).relative_to(root).as_posix()}"
            )
            continue
        actual_sha = _sha256_file(source_path)
        expected_sha = meta["sha256"]
        if actual_sha != expected_sha:
            errors.append(
                f"Desvio de SHA-256 em {BUILD_MANIFEST_REL.as_posix()} para '{rel_name}': "
                f"esperado {expected_sha}, obtido {actual_sha}. "
                "Execute: python3 tools/scripts/sync_params.py --generate"
            )
    return errors


def update_build_manifest_hashes(root: Path) -> bool:
    """Atualiza os hashes SHA-256 em ``lean-llm-agi/build-manifest.json``."""
    manifest_path = root / BUILD_MANIFEST_REL
    if not manifest_path.exists():
        return False

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    sources = manifest.get("sources")
    if not isinstance(sources, dict):
        return False

    lean_dir = manifest_path.parent
    changed = False
    for rel_name, meta in sources.items():
        source_path = lean_dir / rel_name
        if source_path.is_file() and isinstance(meta, dict):
            actual_sha = _sha256_file(source_path)
            if meta.get("sha256") != actual_sha:
                meta["sha256"] = actual_sha
                changed = True

    if changed:
        manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return changed


def check_wiring(root: Path, scope: str = "all") -> list[str]:
    """Executa todas as regras declarativas de wiring para o escopo escolhido."""
    errors: list[str] = []
    for rule in WIRING_RULES:
        if scope != "all" and rule.scope != scope:
            continue
        consumer_path = root / rule.consumer_rel
        if not consumer_path.exists():
            errors.append(f"Consumidor ausente: {rule.consumer_rel.as_posix()}")
            continue
        content = consumer_path.read_text(encoding="utf-8")
        if not rule.pattern.search(content):
            errors.append(f"{rule.consumer_rel.as_posix()} deve {rule.description}.")
    return errors


def build_targets(root: Path, scope: str = "all") -> list[tuple[Path, Path, str, str]]:
    """Carrega manifestos e retorna lista de (path_absoluto, rel, conteúdo, manifesto)."""
    targets: list[tuple[Path, Path, str, str]] = []

    if scope in ("all", "zeno"):
        zeno_params = sync_zeno_params.load_manifest(root / sync_zeno_params.MANIFEST_REL)
        targets.extend(
            [
                (
                    root / sync_zeno_params.C_HEADER_REL,
                    sync_zeno_params.C_HEADER_REL,
                    sync_zeno_params.render_c_header(zeno_params),
                    sync_zeno_params.MANIFEST_REL.as_posix(),
                ),
                (
                    root / sync_zeno_params.LEAN_MODULE_REL,
                    sync_zeno_params.LEAN_MODULE_REL,
                    sync_zeno_params.render_lean_module(zeno_params),
                    sync_zeno_params.MANIFEST_REL.as_posix(),
                ),
            ]
        )

    if scope in ("all", "agi"):
        agi_params = sync_agi_params.load_manifest(root / sync_agi_params.MANIFEST_REL)
        targets.extend(
            [
                (
                    root / sync_agi_params.LEAN_MODULE_REL,
                    sync_agi_params.LEAN_MODULE_REL,
                    sync_agi_params.render_lean_module(agi_params),
                    sync_agi_params.MANIFEST_REL.as_posix(),
                ),
                (
                    root / LEAN_KERNEL_MODULE_REL,
                    LEAN_KERNEL_MODULE_REL,
                    render_agi_kernel_params_lean(agi_params),
                    sync_agi_params.MANIFEST_REL.as_posix(),
                ),
                (
                    root / C_AGI_VALIDATORS_HEADER_REL,
                    C_AGI_VALIDATORS_HEADER_REL,
                    render_agi_validators_h(agi_params),
                    sync_agi_params.MANIFEST_REL.as_posix(),
                ),
                (
                    root / sync_agi_params.PYTHON_MODULE_REL,
                    sync_agi_params.PYTHON_MODULE_REL,
                    sync_agi_params.render_python_module(agi_params),
                    sync_agi_params.MANIFEST_REL.as_posix(),
                ),
                (
                    root / sync_agi_params.RUST_MODULE_REL,
                    sync_agi_params.RUST_MODULE_REL,
                    sync_agi_params.render_rust_module(agi_params),
                    sync_agi_params.MANIFEST_REL.as_posix(),
                ),
            ]
        )

    return targets


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Executor unificado de geração e validação de parâmetros Zeno e AGI "
            "(C, Lean 4, Python, Rust e lean-llm-agi/build-manifest.json)."
        )
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--generate",
        action="store_true",
        help="Gera todos os artefatos de parâmetros e atualiza hashes em build-manifest.json.",
    )
    mode.add_argument(
        "--check",
        action="store_true",
        help="Valida artefatos gerados, regras de wiring e hashes em build-manifest.json.",
    )
    parser.add_argument(
        "--scope",
        choices=("all", "zeno", "agi"),
        default="all",
        help="Escopo de sincronização (padrão: all).",
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=ROOT,
        help="Diretório raiz do repositório (padrão: raiz detectada automaticamente).",
    )
    args = parser.parse_args(argv)
    root = args.root.resolve()

    try:
        targets = build_targets(root, scope=args.scope)
    except (ValueError, json.JSONDecodeError) as exc:
        print(f"::error::{exc}", file=sys.stderr)
        return 1

    if args.check:
        errors: list[str] = []
        for target_path, _, expected, manifest_name in targets:
            errors.extend(check_target(target_path, expected, root, manifest_name))
        errors.extend(check_wiring(root, scope=args.scope))
        if args.scope in ("all", "agi"):
            errors.extend(check_build_manifest_hashes(root))
        if errors:
            for err in errors:
                print(f"::error::{err}", file=sys.stderr)
            return 1
        print(
            "ok: todos os parâmetros gerados, regras de wiring e hashes de build-manifest.json "
            f"estão sincronizados (escopo={args.scope})."
        )
        return 0

    for target_path, rel_path, content, _ in targets:
        target_path.parent.mkdir(parents=True, exist_ok=True)
        target_path.write_text(content, encoding="utf-8")
        print(f"Gerado: {rel_path.as_posix()}")

    if args.scope in ("all", "agi") and update_build_manifest_hashes(root):
        print(f"Atualizado: {BUILD_MANIFEST_REL.as_posix()}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
