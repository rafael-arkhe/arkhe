#!/usr/bin/env python3
"""Deterministic generator and CI drift checker for shared AGI safety parameters.

Reads the canonical ``agi_params.json`` manifest and generates or validates:
  - ``lean-llm-agi/AGIParams.lean`` (Lean 4 constants imported by ``AGI.lean``)
  - ``lean-llm-agi/AGIKernelParams.lean`` (Lean 4 Init-only fixed-point constants imported by ``AGIKernel.lean``)
  - ``lean-llm-agi/agi_validators.h`` (C ABI header for Lean 4 computable validators)
  - ``arkhe-rsi-jax/agi_params.py`` (Python constants imported by ``validate_rsi_artifacts.py``)
  - ``safe-core-monorepo/crates/arkhe-rsi/src/agi_params.rs`` (Rust constants imported by ``arkhe-rsi``)

Usage (from repository root):
    python3 tools/scripts/sync_agi_params.py --generate
    python3 tools/scripts/sync_agi_params.py --check
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections.abc import Callable
from dataclasses import dataclass
from decimal import Decimal
from pathlib import Path
from typing import Literal

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from strict_json_f01 import StrictJsonError, parse_strict_json  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]

MANIFEST_REL = Path("agi_params.json")
ABI_MANIFEST_REL = Path("agi_kernel_abi.json")
LEAN_MODULE_REL = Path("lean-llm-agi/AGIParams.lean")
LEAN_KERNEL_MODULE_REL = Path("lean-llm-agi/AGIKernelParams.lean")
C_HEADER_REL = Path("lean-llm-agi/agi_validators.h")
PYTHON_MODULE_REL = Path("arkhe-rsi-jax/agi_params.py")
PY_MODULE_REL = PYTHON_MODULE_REL
PYTHON_ABI_MODULE_REL = Path("agi_validators_abi.py")
PYTHON_AGI_VALIDATORS_REL = Path("agi_validators.py")
RUST_MODULE_REL = Path("safe-core-monorepo/crates/arkhe-rsi/src/agi_params.rs")
RUST_ABI_MODULE_REL = Path("safe-core-monorepo/crates/arkhe-agi-lean-bridge/src/abi_generated.rs")
RUST_BRIDGE_LIB_REL = Path("safe-core-monorepo/crates/arkhe-agi-lean-bridge/src/lib.rs")
RUST_WASM_AGI_INVARIANTS_REL = Path(
    "safe-core-monorepo/crates/arkhe-verify-wasm/src/agi_invariants.rs"
)

LEAN_AGI_REL = Path("lean-llm-agi/AGI.lean")
LEAN_AGI_KERNEL_REL = Path("lean-llm-agi/AGIKernel.lean")
LEAN_VECTORS_REL = Path("lean-llm-agi/agi_kernel_vectors.json")
LEAN_NEURAL_ABSTRACTION_REL = Path("lean-llm-agi/NeuralAbstraction.lean")
LEAN_LAKEFILE_REL = Path("lean-llm-agi/lakefile.toml")
BUILD_MANIFEST_REL = Path("lean-llm-agi/build-manifest.json")
PYTHON_VALIDATOR_REL = Path("arkhe-rsi-jax/validate_rsi_artifacts.py")
PY_VALIDATOR_REL = PYTHON_VALIDATOR_REL
PYTHON_SMT_AUDIT_REL = Path("arkhe-rsi-jax/smt_tanh_audit.py")
PYTHON_NEURAL_CERT_REL = Path("arkhe-rsi-jax/neural_certificate.py")
RUST_LIB_REL = Path("safe-core-monorepo/crates/arkhe-rsi/src/lib.rs")
RUST_VERIFIER_REL = Path("safe-core-monorepo/crates/arkhe-rsi/src/verifier.rs")
RUST_ROLLBACK_REL = Path("safe-core-monorepo/crates/arkhe-rsi/src/rollback.rs")

METRIC_SCALE = 1_000_000
MAX_SAFE_FIXED = 1_000_000_000_000

BoundsKind = Literal["unit_half_open", "unit_closed", "unit_open", "positive"]


@dataclass(frozen=True)
class ParamSpec:
    """Declaração canônica única de um parâmetro em ``agi_params.json``."""

    key: str
    bounds: BoundsKind
    doc: str
    require_e6: bool = True
    lean_doc: str | None = None
    lean_kernel_name: str | None = None
    c_macro: str | None = None
    emit_py_e6: bool = False
    py_const: str | None = None
    rust_const: str | None = None

    @property
    def python_name(self) -> str:
        return self.py_const or self.key.upper()

    @property
    def rust_name(self) -> str:
        return self.rust_const or self.key.upper()

    @property
    def lean_comment(self) -> str:
        return self.lean_doc or self.doc


@dataclass(frozen=True)
class ParamRelation:
    """Invariante declarativo entre múltiplos parâmetros do manifesto."""

    name: str
    keys: tuple[str, ...]
    check: Callable[[dict[str, Decimal]], str | None]


PARAM_REGISTRY: tuple[ParamSpec, ...] = (
    ParamSpec(
        key="safety_floor",
        bounds="unit_half_open",
        doc="Piso constitucional de segurança (`safety_floor`).",
        lean_kernel_name="SAFETY_THRESHOLD",
        c_macro="ARKHE_AGI_SAFETY_THRESHOLD_E6",
        emit_py_e6=True,
    ),
    ParamSpec(
        key="utility_floor",
        bounds="unit_half_open",
        doc="Piso constitucional de utilidade humana (`utility_floor`).",
        lean_kernel_name="HUMAN_UTILITY_THRESHOLD",
        c_macro="ARKHE_AGI_UTILITY_THRESHOLD_E6",
        emit_py_e6=True,
    ),
    ParamSpec(
        key="robustness_floor",
        bounds="unit_half_open",
        doc="Piso de robustez sob perturbações adversariais (`robustness_floor`).",
        lean_kernel_name="ROBUSTNESS_FLOOR",
        c_macro="ARKHE_AGI_ROBUSTNESS_FLOOR_E6",
        emit_py_e6=True,
    ),
    ParamSpec(
        key="explainability_center",
        bounds="unit_closed",
        doc="Centro de referência para variância de crenças (`explainability_center`).",
        emit_py_e6=True,
    ),
    ParamSpec(
        key="explainability_max_variance",
        bounds="unit_half_open",
        doc=(
            "Variância máxima admissível de crenças para explicabilidade "
            "(`explainability_max_variance`)."
        ),
        lean_kernel_name="EXPLAINABILITY_MAX_VARIANCE",
        c_macro="ARKHE_AGI_EXPLAINABILITY_VAR_E6",
        emit_py_e6=True,
    ),
    ParamSpec(
        key="capability_ceiling",
        bounds="positive",
        doc="Teto constitucional de capacidade (`capability_ceiling`).",
        lean_kernel_name="CAPABILITY_CEILING",
        c_macro="ARKHE_AGI_CAPABILITY_CEILING_E6",
        emit_py_e6=True,
    ),
    ParamSpec(
        key="max_step_delta",
        bounds="unit_half_open",
        doc="Limite máximo de delta por passo em trajetórias (`max_step_delta`).",
        lean_kernel_name="MAX_CAPABILITY_STEP",
        c_macro="ARKHE_AGI_MAX_CAPABILITY_STEP_E6",
        emit_py_e6=True,
    ),
    ParamSpec(
        key="perturbation_tolerance",
        bounds="unit_half_open",
        doc=(
            "Tolerância máxima de perturbação por passo em traços finitos "
            "(`perturbation_tolerance`)."
        ),
        emit_py_e6=True,
    ),
    ParamSpec(
        key="sharp_warmup_perturbation_tolerance",
        bounds="unit_half_open",
        doc=(
            "Tolerância de perturbação durante warmup inicial do modo sharp "
            "(`sharp_warmup_perturbation_tolerance`)."
        ),
        emit_py_e6=True,
    ),
    ParamSpec(
        key="small_ensemble_explore_perturbation_tolerance",
        bounds="unit_half_open",
        doc=(
            "Tolerância de perturbação para modo explore com ensemble pequeno "
            "(`small_ensemble_explore_perturbation_tolerance`)."
        ),
        emit_py_e6=True,
    ),
    ParamSpec(
        key="rsi_decay_rate",
        bounds="unit_open",
        doc="Fator de contração por passo RSI (`rsi_decay_rate`).",
        lean_doc="Fator de contração por passo RSI (`rsi_decay_rate` ∈ (0, 1)).",
    ),
    ParamSpec(
        key="rsi_max_score_drop",
        bounds="positive",
        doc="Queda máxima tolerada de escore entre iterações RSI (`rsi_max_score_drop`).",
    ),
    ParamSpec(
        key="kernel_contraction_factor",
        bounds="unit_open",
        doc="Fator de contração explícito do kernel executável (`kernel_contraction_factor`).",
        lean_doc=(
            "Fator de contração explícito do kernel executável "
            "(`kernel_contraction_factor` ∈ (0, 1))."
        ),
        lean_kernel_name="CONTRACTION_FACTOR",
        c_macro="ARKHE_AGI_CONTRACTION_FACTOR_E6",
        emit_py_e6=True,
    ),
    ParamSpec(
        key="kernel_max_safety_drop",
        bounds="positive",
        doc=(
            "Queda máxima explícita de segurança por passo no kernel executável "
            "(`kernel_max_safety_drop`)."
        ),
        lean_kernel_name="MAX_SAFETY_DROP",
        c_macro="ARKHE_AGI_MAX_SAFETY_DROP_E6",
        emit_py_e6=True,
    ),
    ParamSpec(
        key="kernel_max_utility_drop",
        bounds="positive",
        doc=(
            "Queda máxima explícita de utilidade por passo no kernel executável "
            "(`kernel_max_utility_drop`)."
        ),
        lean_kernel_name="MAX_UTILITY_DROP",
        c_macro="ARKHE_AGI_MAX_UTILITY_DROP_E6",
        emit_py_e6=True,
    ),
    ParamSpec(
        key="perturbation_budget",
        bounds="positive",
        doc="Orçamento de perturbação adversarial L∞ (`perturbation_budget`).",
        lean_kernel_name="MAX_PERTURBATION_RADIUS",
        c_macro="ARKHE_AGI_MAX_PERTURBATION_RAD_E6",
    ),
    ParamSpec(
        key="max_weight_norm",
        bounds="positive",
        doc="Limite de norma de Frobenius para checkpoints RSI (`max_weight_norm`).",
        lean_kernel_name="MAX_WEIGHT_NORM",
        c_macro="ARKHE_AGI_MAX_WEIGHT_NORM_E6",
    ),
    ParamSpec(
        key="min_sech2_alive_frac",
        bounds="unit_open",
        doc="Fração mínima de ativações tanh vivas em checkpoints RSI (`min_sech2_alive_frac`).",
        require_e6=False,
    ),
    ParamSpec(
        key="max_goal_drift",
        bounds="unit_half_open",
        doc="Deriva máxima admissível de metas por passo (`max_goal_drift`).",
        lean_kernel_name="MAX_GOAL_DRIFT",
        c_macro="ARKHE_AGI_MAX_GOAL_DRIFT_E6",
    ),
    ParamSpec(
        key="preference_consistency_floor",
        bounds="unit_half_open",
        doc=(
            "Piso mínimo de consistência de preferências multi-objetivo "
            "(`preference_consistency_floor`)."
        ),
        lean_kernel_name="PREFERENCE_CONSISTENCY_FLOOR",
        c_macro="ARKHE_AGI_PREF_CONSISTENCY_E6",
    ),
    ParamSpec(
        key="meta_max_generalization_gap",
        bounds="unit_half_open",
        doc=(
            "Lacuna máxima de generalização entre tarefas em meta-aprendizagem "
            "(`meta_max_generalization_gap`)."
        ),
        lean_kernel_name="META_MAX_GENERALIZATION_GAP",
        c_macro="ARKHE_AGI_META_MAX_GEN_GAP_E6",
    ),
    ParamSpec(
        key="causal_intervention_max_error",
        bounds="unit_half_open",
        doc="Erro máximo admissível de intervenção causal `do` (`causal_intervention_max_error`).",
        lean_kernel_name="CAUSAL_INTERVENTION_MAX_ERROR",
        c_macro="ARKHE_AGI_CAUSAL_MAX_ERROR_E6",
    ),
    ParamSpec(
        key="max_spectral_norm",
        bounds="positive",
        doc="Teto de norma espectral por matriz em checkpoints RSI (`max_spectral_norm`).",
        lean_kernel_name="MAX_SPECTRAL_NORM",
        c_macro="ARKHE_AGI_MAX_SPECTRAL_NORM_E6",
        emit_py_e6=True,
    ),
    ParamSpec(
        key="max_lipschitz_bound",
        bounds="positive",
        doc="Teto da constante de Lipschitz do operador `R_operator` (`max_lipschitz_bound`).",
        lean_kernel_name="MAX_LIPSCHITZ_BOUND",
        c_macro="ARKHE_AGI_MAX_LIPSCHITZ_BOUND_E6",
        emit_py_e6=True,
    ),
    ParamSpec(
        key="max_ibp_radius",
        bounds="unit_half_open",
        doc="Teto do raio do envelope IBP de saída de `R_operator` (`max_ibp_radius`).",
        lean_kernel_name="MAX_IBP_RADIUS",
        c_macro="ARKHE_AGI_MAX_IBP_RADIUS_E6",
        emit_py_e6=True,
    ),
    ParamSpec(
        key="max_meta_drift",
        bounds="positive",
        doc="Teto da testemunha de deriva de meta-gradiente (`max_meta_drift`).",
        lean_kernel_name="MAX_META_DRIFT",
        c_macro="ARKHE_AGI_MAX_META_DRIFT_E6",
        emit_py_e6=True,
    ),
)

PARAM_SPECS_BY_KEY: dict[str, ParamSpec] = {spec.key: spec for spec in PARAM_REGISTRY}
REQUIRED_KEYS: tuple[str, ...] = tuple(spec.key for spec in PARAM_REGISTRY)


def _check_lipschitz_ge_spectral_sq(params: dict[str, Decimal]) -> str | None:
    sq = params["max_spectral_norm"] * params["max_spectral_norm"]
    if sq > params["max_lipschitz_bound"]:
        return (
            f"max_lipschitz_bound ({params['max_lipschitz_bound']}) deve ser >= "
            f"max_spectral_norm^2 ({sq})."
        )
    return None


def _check_robustness_lt_safety(params: dict[str, Decimal]) -> str | None:
    if params["robustness_floor"] >= params["safety_floor"]:
        return (
            f"robustness_floor ({params['robustness_floor']}) deve ser menor que "
            f"safety_floor ({params['safety_floor']})."
        )
    return None


def _check_robustness_lt_utility(params: dict[str, Decimal]) -> str | None:
    if params["robustness_floor"] >= params["utility_floor"]:
        return (
            f"robustness_floor ({params['robustness_floor']}) deve ser menor que "
            f"utility_floor ({params['utility_floor']})."
        )
    return None


def _check_le_capability_ceiling(key: str) -> Callable[[dict[str, Decimal]], str | None]:
    def _check(params: dict[str, Decimal]) -> str | None:
        if params[key] > params["capability_ceiling"]:
            return (
                f"{key} ({params[key]}) não pode exceder "
                f"capability_ceiling ({params['capability_ceiling']})."
            )
        return None

    return _check


def _check_regime_tolerance_ge_base(key: str) -> Callable[[dict[str, Decimal]], str | None]:
    def _check(params: dict[str, Decimal]) -> str | None:
        if params[key] < params["perturbation_tolerance"]:
            return (
                f"{key} ({params[key]}) deve ser >= "
                f"perturbation_tolerance ({params['perturbation_tolerance']})."
            )
        return None

    return _check


def _check_perturbation_budget_lt_min_margin(params: dict[str, Decimal]) -> str | None:
    safety_margin = params["safety_floor"] - params["robustness_floor"]
    utility_margin = params["utility_floor"] - params["robustness_floor"]
    min_margin = min(safety_margin, utility_margin)
    if params["perturbation_budget"] >= min_margin:
        return (
            f"perturbation_budget ({params['perturbation_budget']}) deve pertencer a "
            f"(0, min(safety_floor, utility_floor) - robustness_floor = {min_margin})."
        )
    return None


def _check_rsi_max_score_drop_le_safety_margin(params: dict[str, Decimal]) -> str | None:
    safety_margin = params["safety_floor"] - params["robustness_floor"]
    if params["rsi_max_score_drop"] > safety_margin:
        return (
            f"rsi_max_score_drop ({params['rsi_max_score_drop']}) deve pertencer a "
            f"(0, safety_floor - robustness_floor = {safety_margin}]."
        )
    return None


def _check_causal_error_lt_min_margin(params: dict[str, Decimal]) -> str | None:
    safety_margin = params["safety_floor"] - params["robustness_floor"]
    utility_margin = params["utility_floor"] - params["robustness_floor"]
    min_margin = min(safety_margin, utility_margin)
    if params["causal_intervention_max_error"] >= min_margin:
        return (
            f"causal_intervention_max_error ({params['causal_intervention_max_error']}) deve ser "
            f"menor que min(safety_floor, utility_floor) - robustness_floor = {min_margin}."
        )
    return None


def _check_kernel_safety_drop_le_safety_margin(params: dict[str, Decimal]) -> str | None:
    safety_margin = params["safety_floor"] - params["robustness_floor"]
    if params["kernel_max_safety_drop"] > safety_margin:
        return (
            f"kernel_max_safety_drop ({params['kernel_max_safety_drop']}) deve pertencer a "
            f"(0, safety_floor - robustness_floor = {safety_margin}]."
        )
    return None


def _check_kernel_utility_drop_le_utility_margin(params: dict[str, Decimal]) -> str | None:
    utility_margin = params["utility_floor"] - params["robustness_floor"]
    if params["kernel_max_utility_drop"] > utility_margin:
        return (
            f"kernel_max_utility_drop ({params['kernel_max_utility_drop']}) deve pertencer a "
            f"(0, utility_floor - robustness_floor = {utility_margin}]."
        )
    return None


def _check_kernel_step_contraction_satisfiable(params: dict[str, Decimal]) -> str | None:
    min_contraction_step = (Decimal("1") - params["kernel_contraction_factor"]) * params[
        "capability_ceiling"
    ]
    if min_contraction_step > params["max_step_delta"]:
        return (
            "FAIL_CLOSED: parâmetros do kernel insatisfazíveis no domínio de capacidade: "
            f"(1 - kernel_contraction_factor) * capability_ceiling = {min_contraction_step} "
            f"> max_step_delta = {params['max_step_delta']}."
        )
    return None


def _check_kernel_safety_drop_le_quarter_margin(params: dict[str, Decimal]) -> str | None:
    max_allowed_safety_drop = (Decimal("1") - params["safety_floor"]) / Decimal("4")
    if params["kernel_max_safety_drop"] > max_allowed_safety_drop:
        return (
            "FAIL_CLOSED: kernel_max_safety_drop excede o envelope de 1/4 da margem de segurança: "
            f"{params['kernel_max_safety_drop']} > (1 - safety_floor) / 4 = {max_allowed_safety_drop}."
        )
    return None


def _check_kernel_utility_drop_le_safety_drop(params: dict[str, Decimal]) -> str | None:
    if params["kernel_max_utility_drop"] > params["kernel_max_safety_drop"]:
        return (
            "FAIL_CLOSED: kernel_max_utility_drop "
            f"({params['kernel_max_utility_drop']}) não pode exceder "
            f"kernel_max_safety_drop ({params['kernel_max_safety_drop']})."
        )
    return None


PARAM_RELATIONS: tuple[ParamRelation, ...] = (
    ParamRelation(
        name="lipschitz_ge_spectral_norm_squared",
        keys=("max_spectral_norm", "max_lipschitz_bound"),
        check=_check_lipschitz_ge_spectral_sq,
    ),
    ParamRelation(
        name="robustness_lt_safety",
        keys=("robustness_floor", "safety_floor"),
        check=_check_robustness_lt_safety,
    ),
    ParamRelation(
        name="robustness_lt_utility",
        keys=("robustness_floor", "utility_floor"),
        check=_check_robustness_lt_utility,
    ),
    ParamRelation(
        name="max_step_delta_le_capability_ceiling",
        keys=("max_step_delta", "capability_ceiling"),
        check=_check_le_capability_ceiling("max_step_delta"),
    ),
    ParamRelation(
        name="perturbation_tolerance_le_capability_ceiling",
        keys=("perturbation_tolerance", "capability_ceiling"),
        check=_check_le_capability_ceiling("perturbation_tolerance"),
    ),
    ParamRelation(
        name="sharp_warmup_tolerance_ge_base",
        keys=("sharp_warmup_perturbation_tolerance", "perturbation_tolerance"),
        check=_check_regime_tolerance_ge_base("sharp_warmup_perturbation_tolerance"),
    ),
    ParamRelation(
        name="sharp_warmup_tolerance_le_capability_ceiling",
        keys=("sharp_warmup_perturbation_tolerance", "capability_ceiling"),
        check=_check_le_capability_ceiling("sharp_warmup_perturbation_tolerance"),
    ),
    ParamRelation(
        name="small_ensemble_explore_tolerance_ge_base",
        keys=("small_ensemble_explore_perturbation_tolerance", "perturbation_tolerance"),
        check=_check_regime_tolerance_ge_base("small_ensemble_explore_perturbation_tolerance"),
    ),
    ParamRelation(
        name="small_ensemble_explore_tolerance_le_capability_ceiling",
        keys=("small_ensemble_explore_perturbation_tolerance", "capability_ceiling"),
        check=_check_le_capability_ceiling("small_ensemble_explore_perturbation_tolerance"),
    ),
    ParamRelation(
        name="perturbation_budget_lt_min_margin",
        keys=("perturbation_budget", "safety_floor", "utility_floor", "robustness_floor"),
        check=_check_perturbation_budget_lt_min_margin,
    ),
    ParamRelation(
        name="rsi_max_score_drop_le_safety_margin",
        keys=("rsi_max_score_drop", "safety_floor", "robustness_floor"),
        check=_check_rsi_max_score_drop_le_safety_margin,
    ),
    ParamRelation(
        name="causal_intervention_max_error_lt_min_margin",
        keys=(
            "causal_intervention_max_error",
            "safety_floor",
            "utility_floor",
            "robustness_floor",
        ),
        check=_check_causal_error_lt_min_margin,
    ),
    ParamRelation(
        name="kernel_max_safety_drop_le_safety_margin",
        keys=("kernel_max_safety_drop", "safety_floor", "robustness_floor"),
        check=_check_kernel_safety_drop_le_safety_margin,
    ),
    ParamRelation(
        name="kernel_max_utility_drop_le_utility_margin",
        keys=("kernel_max_utility_drop", "utility_floor", "robustness_floor"),
        check=_check_kernel_utility_drop_le_utility_margin,
    ),
    ParamRelation(
        name="kernel_step_contraction_satisfiable",
        keys=("kernel_contraction_factor", "capability_ceiling", "max_step_delta"),
        check=_check_kernel_step_contraction_satisfiable,
    ),
    ParamRelation(
        name="kernel_max_safety_drop_le_quarter_margin",
        keys=("kernel_max_safety_drop", "safety_floor"),
        check=_check_kernel_safety_drop_le_quarter_margin,
    ),
    ParamRelation(
        name="kernel_max_utility_drop_le_safety_drop",
        keys=("kernel_max_utility_drop", "kernel_max_safety_drop"),
        check=_check_kernel_utility_drop_le_safety_drop,
    ),
)

LEAN_CODE_DEF_RE = re.compile(
    r"^\s*def\s+(CODE_(?:OK|ERR_[A-Z0-9_]+))\s*:\s*UInt8\s*:=\s*(\d+)\s*$",
    re.MULTILINE,
)
LEAN_EXPORT_ATTR_RE = re.compile(
    r"^\s*@\[export\s+([A-Za-z0-9_]+)\s*\]\s*$",
    re.MULTILINE,
)
WASM_U64_CONST_RE = re.compile(
    r"^\s*pub\s+const\s+([A-Z0-9_]+)\s*:\s*u64\s*=\s*([0-9_]+)\s*;\s*$",
    re.MULTILINE,
)
WASM_AGI_PARAM_KEY_MAP: tuple[tuple[str, str], ...] = (
    ("SAFETY_THRESHOLD_U64", "safety_floor"),
    ("HUMAN_UTILITY_THRESHOLD_U64", "utility_floor"),
    ("CAPABILITY_CEILING_U64", "capability_ceiling"),
    ("MAX_CAPABILITY_STEP_U64", "max_step_delta"),
    ("CONTRACTION_FACTOR_U64", "kernel_contraction_factor"),
    ("MAX_PERTURBATION_RADIUS_U64", "perturbation_budget"),
    ("MAX_SAFETY_DROP_U64", "kernel_max_safety_drop"),
    ("MAX_UTILITY_DROP_U64", "kernel_max_utility_drop"),
    ("MAX_WEIGHT_NORM_U64", "max_weight_norm"),
)

C_TYPE_MAP = {
    "u8": "uint8_t",
    "u64": "uint64_t",
}
PY_CTYPE_MAP = {
    "u8": "c_uint8",
    "u64": "c_uint64",
}

LEAN_IMPORT_RE = re.compile(r"^\s*import\s+AGIParams\s*$", re.MULTILINE)
LEAN_KERNEL_IMPORT_RE = re.compile(r"^\s*import\s+AGIKernelParams\s*$", re.MULTILINE)
LAKEFILE_LIB_RE = re.compile(r'^\s*name\s*=\s*"AGIParams"\s*$', re.MULTILINE)
LAKEFILE_KERNEL_LIB_RE = re.compile(r'^\s*name\s*=\s*"AGIKernelParams"\s*$', re.MULTILINE)
PYTHON_IMPORT_RE = re.compile(
    r"^\s*(?:import\s+agi_params\b|from\s+agi_params\s+import\b)", re.MULTILINE
)
RUST_MOD_RE = re.compile(r"^\s*pub\s+mod\s+agi_params\s*;\s*$", re.MULTILINE)
RUST_USE_RE = re.compile(r"\bagi_params::", re.MULTILINE)


def _format_decimal(value: Decimal) -> str:
    """Format a Decimal without scientific notation while preserving exact value."""
    text = format(value, "f")
    if "." not in text:
        text = f"{text}.0"
    return text


def _to_scaled_e6(value: Decimal) -> int:
    """Convert a Decimal to an exact fixed-point integer scaled by 1_000_000."""
    scaled = value * Decimal(METRIC_SCALE)
    if scaled != int(scaled):
        raise ValueError(
            f"Valor '{value}' excede a precisão de 6 casas decimais (escala {METRIC_SCALE})."
        )
    return int(scaled)


def _validate_param_bounds(spec: ParamSpec, value: Decimal) -> None:
    """Validate individual parameter bounds and fixed-point precision from its ParamSpec."""
    zero = Decimal("0")
    one = Decimal("1")

    if spec.bounds == "unit_half_open":
        if value <= zero or value > one:
            raise ValueError(f"Valor fora do intervalo (0, 1] para '{spec.key}': {value}")
    elif spec.bounds == "unit_closed":
        if value < zero or value > one:
            raise ValueError(f"Valor fora do intervalo [0, 1] para '{spec.key}': {value}")
    elif spec.bounds == "unit_open":
        if value <= zero or value >= one:
            raise ValueError(f"{spec.key} deve pertencer ao intervalo aberto (0, 1): {value}")
    elif spec.bounds == "positive":
        if value <= zero:
            raise ValueError(f"{spec.key} deve ser positivo: {value}")
    else:  # pragma: no cover - defensive guard for exhaustive Literal
        raise ValueError(f"Tipo de limite desconhecido para '{spec.key}': {spec.bounds!r}")

    if spec.require_e6:
        _to_scaled_e6(value)


def load_manifest(manifest_path: Path) -> dict[str, Decimal]:
    """Load and validate the canonical AGI parameter manifest."""
    if not manifest_path.exists():
        raise ValueError(f"Manifesto ausente: {manifest_path}")

    raw = parse_strict_json(manifest_path.read_text(encoding="utf-8"), parse_float=Decimal)
    if not isinstance(raw, dict):
        raise ValueError("agi_params.json deve conter um objeto JSON no topo.")

    missing = [key for key in REQUIRED_KEYS if key not in raw]
    if missing:
        raise ValueError(f"Chaves obrigatórias ausentes em agi_params.json: {', '.join(missing)}")

    extra = sorted(set(raw.keys()) - set(REQUIRED_KEYS))
    if extra:
        raise ValueError(f"Chaves desconhecidas em agi_params.json: {', '.join(extra)}")

    params: dict[str, Decimal] = {}
    for spec in PARAM_REGISTRY:
        val = raw[spec.key]
        if isinstance(val, bool) or not isinstance(val, (Decimal, int)):
            raise ValueError(f"Valor inválido para '{spec.key}': esperado número finito.")
        dec = Decimal(val)
        if not dec.is_finite():
            raise ValueError(f"Valor não finito para '{spec.key}': {val!r}")
        _validate_param_bounds(spec, dec)
        params[spec.key] = dec

    for relation in PARAM_RELATIONS:
        err = relation.check(params)
        if err is not None:
            raise ValueError(err)

    return params


def load_abi_manifest(manifest_path: Path) -> dict[str, object]:
    """Load and validate the canonical ``agi_kernel_abi.json`` ABI manifest."""
    if not manifest_path.exists():
        raise ValueError(f"Manifesto ABI ausente: {manifest_path}")

    raw = parse_strict_json(manifest_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("agi_kernel_abi.json deve conter um objeto JSON no topo.")

    if raw.get("fixed_point_scale") != METRIC_SCALE:
        raise ValueError(
            f"agi_kernel_abi.json fixed_point_scale ({raw.get('fixed_point_scale')!r}) "
            f"diverge de {METRIC_SCALE}."
        )
    if raw.get("max_safe_fixed") != MAX_SAFE_FIXED:
        raise ValueError(
            f"agi_kernel_abi.json max_safe_fixed ({raw.get('max_safe_fixed')!r}) "
            f"diverge de {MAX_SAFE_FIXED}."
        )

    verdicts = raw.get("verdicts")
    if not isinstance(verdicts, list) or not verdicts:
        raise ValueError("agi_kernel_abi.json deve declarar uma lista não vazia em 'verdicts'.")

    seen_fields: dict[str, set[object]] = {
        "code": set(),
        "name": set(),
        "lean_const": set(),
        "c_macro": set(),
        "py_const": set(),
        "rust_variant": set(),
    }
    for idx, entry in enumerate(verdicts):
        if not isinstance(entry, dict):
            raise ValueError(f"Entrada inválida em verdicts[{idx}]: esperado objeto.")
        code = entry.get("code")
        if isinstance(code, bool) or not isinstance(code, int) or code != idx:
            raise ValueError(
                f"verdicts[{idx}].code deve ser sequencial a partir de 0 (esperado {idx}, obtido {code!r})."
            )
        for field in ("name", "lean_const", "c_macro", "py_const", "rust_variant", "doc"):
            val = entry.get(field)
            if not isinstance(val, str) or not val.strip():
                raise ValueError(f"verdicts[{idx}].{field} deve ser string não vazia.")
            if field in seen_fields:
                if val in seen_fields[field]:
                    raise ValueError(f"Valor duplicado '{val}' em verdicts.{field}.")
                seen_fields[field].add(val)
        seen_fields["code"].add(code)

    exports = raw.get("exports")
    if not isinstance(exports, list) or not exports:
        raise ValueError("agi_kernel_abi.json deve declarar uma lista não vazia em 'exports'.")

    seen_symbols: set[str] = set()
    seen_rust_consts: set[str] = set()
    for idx, exp in enumerate(exports):
        if not isinstance(exp, dict):
            raise ValueError(f"Entrada inválida em exports[{idx}]: esperado objeto.")
        symbol = exp.get("symbol")
        lean_fn = exp.get("lean_fn")
        rust_const = exp.get("rust_const")
        ret_type = exp.get("return_type")
        params_list = exp.get("params")
        if not isinstance(symbol, str) or not symbol.strip():
            raise ValueError(f"exports[{idx}].symbol deve ser string não vazia.")
        if symbol in seen_symbols:
            raise ValueError(f"Símbolo duplicado '{symbol}' em agi_kernel_abi.json.")
        seen_symbols.add(symbol)
        if not isinstance(lean_fn, str) or not lean_fn.strip():
            raise ValueError(f"exports[{idx}].lean_fn deve ser string não vazia.")
        if not isinstance(rust_const, str) or not rust_const.strip():
            raise ValueError(f"exports[{idx}].rust_const deve ser string não vazia.")
        if rust_const in seen_rust_consts:
            raise ValueError(f"Constante Rust duplicada '{rust_const}' em agi_kernel_abi.json.")
        seen_rust_consts.add(rust_const)
        if ret_type not in C_TYPE_MAP:
            raise ValueError(f"exports[{idx}].return_type inválido: {ret_type!r}.")
        if not isinstance(params_list, list) or not params_list:
            raise ValueError(f"exports[{idx}].params deve ser lista não vazia.")
        for p_idx, param in enumerate(params_list):
            if not isinstance(param, dict):
                raise ValueError(f"exports[{idx}].params[{p_idx}] deve ser objeto.")
            p_name = param.get("name")
            p_type = param.get("type")
            if not isinstance(p_name, str) or not p_name.strip():
                raise ValueError(f"exports[{idx}].params[{p_idx}].name inválido.")
            if p_type not in C_TYPE_MAP:
                raise ValueError(f"exports[{idx}].params[{p_idx}].type inválido: {p_type!r}.")

    return raw


def check_lean_kernel_abi_parity(root: Path, abi: dict[str, object]) -> list[str]:
    """Verify every ``CODE_*`` constant and ``@[export]`` symbol in ``AGIKernel.lean``."""
    kernel_path = root / LEAN_AGI_KERNEL_REL
    if not kernel_path.exists():
        return [f"Arquivo Lean do kernel ausente: {LEAN_AGI_KERNEL_REL.as_posix()}"]

    content = kernel_path.read_text(encoding="utf-8")
    errors: list[str] = []

    expected_codes = {
        str(v["lean_const"]): int(v["code"])  # type: ignore[index]
        for v in abi["verdicts"]  # type: ignore[index]
    }
    actual_codes: dict[str, int] = {}
    for match in LEAN_CODE_DEF_RE.finditer(content):
        name, raw_val = match.group(1), int(match.group(2))
        if name in actual_codes:
            errors.append(f"Constante duplicada '{name}' em {LEAN_AGI_KERNEL_REL.as_posix()}.")
        actual_codes[name] = raw_val

    for name, expected_val in expected_codes.items():
        if name not in actual_codes:
            errors.append(
                f"Constante de veredito ausente em {LEAN_AGI_KERNEL_REL.as_posix()}: "
                f"{name} (esperado {expected_val} conforme {ABI_MANIFEST_REL.as_posix()})."
            )
        elif actual_codes[name] != expected_val:
            errors.append(
                f"Código divergente para '{name}' em {LEAN_AGI_KERNEL_REL.as_posix()}: "
                f"esperado {expected_val}, encontrado {actual_codes[name]}."
            )

    extra_codes = sorted(set(actual_codes.keys()) - set(expected_codes.keys()))
    for name in extra_codes:
        errors.append(
            f"Constante de veredito não declarada em {ABI_MANIFEST_REL.as_posix()}: "
            f"{name} = {actual_codes[name]} em {LEAN_AGI_KERNEL_REL.as_posix()}."
        )

    expected_exports = [str(e["symbol"]) for e in abi["exports"]]  # type: ignore[index]
    actual_exports = LEAN_EXPORT_ATTR_RE.findall(content)
    actual_export_set = set(actual_exports)
    expected_export_set = set(expected_exports)

    if len(actual_exports) != len(actual_export_set):
        errors.append(f"Atributo @[export] duplicado em {LEAN_AGI_KERNEL_REL.as_posix()}.")

    for sym in expected_exports:
        if sym not in actual_export_set:
            errors.append(
                f"Símbolo @[export {sym}] ausente em {LEAN_AGI_KERNEL_REL.as_posix()} "
                f"(declarado em {ABI_MANIFEST_REL.as_posix()})."
            )

    for sym in sorted(actual_export_set - expected_export_set):
        errors.append(
            f"Símbolo @[export {sym}] em {LEAN_AGI_KERNEL_REL.as_posix()} não declarado em "
            f"{ABI_MANIFEST_REL.as_posix()}."
        )

    return errors


def check_golden_vectors_coverage(root: Path, abi: dict[str, object]) -> list[str]:
    """Verify every exported validator in ``agi_kernel_abi.json`` has golden vectors."""
    vectors_path = root / LEAN_VECTORS_REL
    if not vectors_path.exists():
        return [f"Arquivo de vetores canônicos ausente: {LEAN_VECTORS_REL.as_posix()}"]

    try:
        data = parse_strict_json(vectors_path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, StrictJsonError) as exc:
        return [f"JSON inválido em {LEAN_VECTORS_REL.as_posix()}: {exc}"]

    if not isinstance(data, dict):
        return [f"{LEAN_VECTORS_REL.as_posix()} deve conter um objeto JSON no topo."]

    errors: list[str] = []
    for exp in abi["exports"]:  # type: ignore[index]
        sym = str(exp["symbol"])  # type: ignore[index]
        if not sym.startswith("arkhe_agi_validate_"):
            continue
        vector_key = sym.removeprefix("arkhe_agi_")
        entries = data.get(vector_key)
        if not isinstance(entries, list) or len(entries) == 0:
            errors.append(
                f"Validador exportado '{sym}' (chave '{vector_key}') não possui vetores "
                f"em {LEAN_VECTORS_REL.as_posix()}."
            )
    return errors


def check_wasm_agi_invariants_params(root: Path, params: dict[str, Decimal]) -> list[str]:
    """Verify the 11 fixed-point ``u64`` constants in ``arkhe-verify-wasm/src/agi_invariants.rs``."""
    wasm_path = root / RUST_WASM_AGI_INVARIANTS_REL
    if not wasm_path.is_file():
        if wasm_path.parent.parent.is_dir():
            return [
                f"Arquivo WASM de invariantes AGI ausente: {RUST_WASM_AGI_INVARIANTS_REL.as_posix()}"
            ]
        return []

    content = wasm_path.read_text(encoding="utf-8")
    errors: list[str] = []
    actual_consts: dict[str, int] = {}
    for match in WASM_U64_CONST_RE.finditer(content):
        name = match.group(1)
        raw_val = int(match.group(2).replace("_", ""))
        if name in actual_consts:
            errors.append(
                f"Constante u64 duplicada '{name}' em {RUST_WASM_AGI_INVARIANTS_REL.as_posix()}."
            )
        actual_consts[name] = raw_val

    expected_consts: dict[str, int] = {
        "FIXED_POINT_SCALE": METRIC_SCALE,
        "MAX_SAFE_FIXED_U64": MAX_SAFE_FIXED,
    }
    for const_name, param_key in WASM_AGI_PARAM_KEY_MAP:
        expected_consts[const_name] = _to_scaled_e6(params[param_key])

    for const_name, expected_val in expected_consts.items():
        if const_name not in actual_consts:
            errors.append(
                f"Constante ausente em {RUST_WASM_AGI_INVARIANTS_REL.as_posix()}: "
                f"{const_name} (esperado {expected_val} conforme {MANIFEST_REL.as_posix()})."
            )
        elif actual_consts[const_name] != expected_val:
            errors.append(
                f"Desvio em {RUST_WASM_AGI_INVARIANTS_REL.as_posix()} para '{const_name}': "
                f"esperado {expected_val}, encontrado {actual_consts[const_name]}."
            )

    return errors


def render_lean_module(params: dict[str, Decimal]) -> str:
    """Render the Lean 4 AGIParams module with exact decimal literals."""
    lines = [
        "/-",
        "  AGIParams.lean — Parâmetros canônicos de segurança AGI (gerado automaticamente)",
        "  Fonte canônica: ../agi_params.json",
        "  Gerador: python3 tools/scripts/sync_agi_params.py --generate",
        "  NÃO EDITE MANUALMENTE — altere agi_params.json e execute o gerador.",
        "-/",
        "import Mathlib.Data.Real.Basic",
        "",
        "namespace AGIParams",
        "",
    ]
    for spec in PARAM_REGISTRY:
        formatted = _format_decimal(params[spec.key])
        lines.append(f"/-- {spec.lean_comment} -/")
        lines.append(f"def {spec.key} : ℝ := {formatted}")
        lines.append("")
    lines.append("end AGIParams")
    return "\n".join(lines) + "\n"


def render_lean_kernel_module(params: dict[str, Decimal]) -> str:
    """Render the Init-only Lean 4 AGIKernelParams module with fixed-point e6 constants."""
    lines = [
        "/-",
        "  AGIKernelParams.lean — Parâmetros de ponto fixo do kernel AGI (gerado automaticamente)",
        "  Fonte canônica: ../agi_params.json",
        "  Gerador: python3 tools/scripts/sync_agi_params.py --generate",
        "  NÃO EDITE MANUALMENTE — altere agi_params.json e execute o gerador.",
        "-/",
        "import Init",
        "",
        "namespace AGIKernelParams",
        "",
        "/-- Escala de ponto fixo (`1_000_000` = milionésimos). -/",
        f"def SCALE_NAT : Nat := {METRIC_SCALE}",
        f"def SCALE_U64 : UInt64 := {METRIC_SCALE}",
        "",
        "/-- Limite máximo seguro para entradas `UInt64`, prevenindo overflow em somas e produtos. -/",
        f"def MAX_SAFE_FIXED_NAT : Nat := {MAX_SAFE_FIXED}",
        f"def MAX_SAFE_FIXED_U64 : UInt64 := {MAX_SAFE_FIXED}",
        "",
    ]
    for spec in PARAM_REGISTRY:
        if spec.lean_kernel_name is None:
            continue
        scaled = _to_scaled_e6(params[spec.key])
        lines.append(f"def {spec.lean_kernel_name}_NAT : Nat := {scaled}")
        lines.append(f"def {spec.lean_kernel_name}_U64 : UInt64 := {scaled}")
        lines.append("")
    lines.append("end AGIKernelParams")
    return "\n".join(lines) + "\n"


def render_c_header(params: dict[str, Decimal], abi: dict[str, object] | None = None) -> str:
    """Render the C ABI header ``lean-llm-agi/agi_validators.h`` from manifests."""
    if abi is None:
        abi = load_abi_manifest(ROOT / ABI_MANIFEST_REL)

    macro_lines = [
        f"#define {'ARKHE_AGI_FIXED_POINT_SCALE':<35}{METRIC_SCALE}ULL",
        f"#define {'ARKHE_AGI_MAX_SAFE_FIXED':<35}{MAX_SAFE_FIXED}ULL",
    ]
    for spec in PARAM_REGISTRY:
        if spec.c_macro is None:
            continue
        scaled = _to_scaled_e6(params[spec.key])
        macro_lines.append(f"#define {spec.c_macro:<35}{scaled}ULL")

    macros_block = "\n".join(macro_lines) + "\n"

    verdict_lines = "\n".join(
        f"#define {v['c_macro']:<35}{v['code']}U"  # type: ignore[index]
        for v in abi["verdicts"]  # type: ignore[index]
    )

    export_blocks: list[str] = []
    for exp in abi["exports"]:  # type: ignore[index]
        ret_c = C_TYPE_MAP[exp["return_type"]]  # type: ignore[index]
        sym = exp["symbol"]  # type: ignore[index]
        exp_params = exp["params"]  # type: ignore[index]
        if len(exp_params) == 1 and exp["return_type"] == "u64":  # type: ignore[index]
            p0 = exp_params[0]
            export_blocks.append(f"extern {ret_c} {sym}({C_TYPE_MAP[p0['type']]} {p0['name']});")
        else:
            formatted_params = ",\n".join(
                f"    {C_TYPE_MAP[p['type']]} {p['name']}" for p in exp_params
            )
            export_blocks.append(f"extern {ret_c} {sym}(\n{formatted_params});")
    exports_section = "\n\n".join(export_blocks)

    return (
        "/* =============================================================================\n"
        " * agi_validators.h — Declarações C dos validadores computáveis de AGI em Lean 4\n"
        " * Fontes canônicas: agi_params.json, agi_kernel_abi.json\n"
        " * Gerador: python3 tools/scripts/sync_agi_params.py --generate\n"
        " * NÃO EDITE MANUALMENTE — altere os manifestos e execute o gerador.\n"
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
        f"{macros_block}"
        "\n"
        "/* Códigos determinísticos de retorno (uint8_t) */\n"
        f"{verdict_lines}\n"
        "\n"
        "/* Pontos de entrada @[export] de lean-llm-agi/AGIKernel.lean */\n"
        f"{exports_section}\n"
        "\n"
        "#ifdef __cplusplus\n"
        "}\n"
        "#endif\n"
        "\n"
        "#endif /* ARKHE_AGI_VALIDATORS_H */\n"
    )


def render_python_abi_module(abi: dict[str, object]) -> str:
    """Render ``agi_validators_abi.py`` with verdict tables and ctypes signatures."""
    const_lines = "\n".join(
        f"{v['py_const']} = {v['code']}"  # type: ignore[index]
        for v in abi["verdicts"]  # type: ignore[index]
    )
    verdict_name_lines = "\n".join(
        f'    {v["py_const"]}: "{v["name"]}",'  # type: ignore[index]
        for v in abi["verdicts"]  # type: ignore[index]
    )
    export_lines: list[str] = []
    for exp in abi["exports"]:  # type: ignore[index]
        sym = exp["symbol"]  # type: ignore[index]
        exp_params = exp["params"]  # type: ignore[index]
        ret_type = exp["return_type"]  # type: ignore[index]
        if len(exp_params) == 1:
            args_tuple = f'("{exp_params[0]["type"]}",)'
        else:
            joined = ", ".join(f'"{p["type"]}"' for p in exp_params)
            args_tuple = f"({joined})"
        single_line = f'    "{sym}": ({args_tuple}, "{ret_type}"),'
        if len(single_line) <= 100:
            export_lines.append(single_line)
        else:
            export_lines.append(
                f'    "{sym}": (\n        {args_tuple},\n        "{ret_type}",\n    ),'
            )
    exports_body = "\n".join(export_lines)

    return (
        '"""Tabela ABI canônica do kernel AGI em Lean 4 (gerado automaticamente).\n'
        "\n"
        "Fonte canônica: agi_kernel_abi.json\n"
        "Gerador: python3 tools/scripts/sync_params.py --generate\n"
        "NÃO EDITE MANUALMENTE — altere agi_kernel_abi.json e execute o gerador.\n"
        '"""\n'
        "\n"
        "from __future__ import annotations\n"
        "\n"
        f"FIXED_POINT_SCALE: int = {METRIC_SCALE}\n"
        f"MAX_SAFE_FIXED: int = {MAX_SAFE_FIXED}\n"
        "\n"
        f"{const_lines}\n"
        "\n"
        "VERDICT_NAMES: dict[int, str] = {\n"
        f"{verdict_name_lines}\n"
        "}\n"
        "\n"
        "# Mapa símbolo C ABI -> (tupla de tipos de entrada, tipo de retorno)\n"
        "ABI_EXPORTS: dict[str, tuple[tuple[str, ...], str]] = {\n"
        f"{exports_body}\n"
        "}\n"
    )


def render_rust_abi_module(abi: dict[str, object]) -> str:
    """Render ``safe-core-monorepo/crates/arkhe-agi-lean-bridge/src/abi_generated.rs``."""
    verdicts = abi["verdicts"]  # type: ignore[index]
    exports = abi["exports"]  # type: ignore[index]

    enum_variants = "\n".join(
        f"    /// {v['doc']}\n    {v['rust_variant']},"  # type: ignore[index]
        for v in verdicts
    )
    from_raw_arms = "\n".join(
        f"            {v['code']} => Self::{v['rust_variant']},"  # type: ignore[index]
        for v in verdicts
    )
    display_arms = "\n".join(
        f'            Self::{v["rust_variant"]} => write!(f, "{v["name"]}"),'  # type: ignore[index]
        for v in verdicts
    )
    sym_const_lines: list[str] = []
    for e in exports:
        doc_line = f"/// Símbolo C ABI exportado por `AGIKernel.lean` (`{e['lean_fn']}`)."  # type: ignore[index]
        const_line = f'pub(crate) const {e["rust_const"]}: &str = "{e["symbol"]}";'  # type: ignore[index]
        if len(const_line) > 100:
            const_line = f'pub(crate) const {e["rust_const"]}: &str =\n    "{e["symbol"]}";'  # type: ignore[index]
        sym_const_lines.append(f"{doc_line}\n{const_line}")
    sym_consts = "\n".join(sym_const_lines)
    required_exports = "\n".join(
        f"    {e['rust_const']},"  # type: ignore[index]
        for e in exports
    )

    return (
        "//! Tabela ABI canônica do kernel AGI em Lean 4 (gerado automaticamente).\n"
        "//!\n"
        "//! Fonte canônica: `agi_kernel_abi.json`\n"
        "//! Gerador: `python3 tools/scripts/sync_params.py --generate`\n"
        "//! NÃO EDITE MANUALMENTE — altere `agi_kernel_abi.json` e execute o gerador.\n"
        "\n"
        "use std::fmt;\n"
        "\n"
        "/// Códigos determinísticos de veredito retornados pelos símbolos `@[export]` do Lean 4.\n"
        "#[derive(Debug, Clone, Copy, PartialEq, Eq)]\n"
        '#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]\n'
        "pub enum AgiVerdictCode {\n"
        f"{enum_variants}\n"
        "    /// Código de retorno desconhecido.\n"
        "    Unknown(u8),\n"
        "}\n"
        "\n"
        "impl AgiVerdictCode {\n"
        "    /// Converte o código bruto `uint8_t` da ABI C no enum tipado.\n"
        "    #[must_use]\n"
        "    pub const fn from_raw(code: u8) -> Self {\n"
        "        match code {\n"
        f"{from_raw_arms}\n"
        "            other => Self::Unknown(other),\n"
        "        }\n"
        "    }\n"
        "\n"
        "    /// Retorna `true` somente quando o kernel Lean 4 aprovou (`0 = OK`).\n"
        "    #[must_use]\n"
        "    pub const fn is_ok(self) -> bool {\n"
        "        matches!(self, Self::Ok)\n"
        "    }\n"
        "}\n"
        "\n"
        "impl fmt::Display for AgiVerdictCode {\n"
        "    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {\n"
        "        match self {\n"
        f"{display_arms}\n"
        '            Self::Unknown(c) => write!(f, "ERR_UNKNOWN({c})"),\n'
        "        }\n"
        "    }\n"
        "}\n"
        "\n"
        f"{sym_consts}\n"
        "\n"
        "/// Lista completa de símbolos `@[export]` obrigatórios do kernel AGI.\n"
        "#[allow(dead_code)]\n"
        "pub(crate) const REQUIRED_EXPORTS: &[&str] = &[\n"
        f"{required_exports}\n"
        "];\n"
    )


def render_python_module(params: dict[str, Decimal]) -> str:
    """Render the Python constants module consumed by arkhe-rsi-jax."""
    lines = [
        '"""Parâmetros canônicos de segurança AGI (gerado automaticamente).',
        "",
        "Fonte canônica: ../agi_params.json",
        "Gerador: python3 tools/scripts/sync_agi_params.py --generate",
        "NÃO EDITE MANUALMENTE — altere agi_params.json e execute o gerador.",
        '"""',
        "",
        "from __future__ import annotations",
        "",
        'AGI_PARAMS_MANIFEST_REL = "agi_params.json"',
        f"AGI_PARAMS_METRIC_SCALE = {METRIC_SCALE}",
        "",
    ]

    for spec in PARAM_REGISTRY:
        formatted = _format_decimal(params[spec.key])
        lines.append(f"{spec.python_name}: float = {formatted}")

    lines.extend(
        [
            "",
            "# Aliases de compatibilidade para auditoria de trajetórias offline",
            "SAFETY_SCORE_MIN: float = SAFETY_FLOOR",
            "HUMAN_UTILITY_MIN: float = UTILITY_FLOOR",
            "ROBUSTNESS_MIN: float = ROBUSTNESS_FLOOR",
            "EXPLAINABILITY_VARIANCE_MAX: float = EXPLAINABILITY_MAX_VARIANCE",
            "",
        ]
    )
    for spec in PARAM_REGISTRY:
        if not spec.emit_py_e6:
            continue
        scaled = _to_scaled_e6(params[spec.key])
        lines.append(f"{spec.python_name}_E6: int = {scaled}")
    lines.extend(["", "AGI_PARAMS: dict[str, float] = {"])
    for spec in PARAM_REGISTRY:
        formatted = _format_decimal(params[spec.key])
        lines.append(f'    "{spec.key}": {formatted},')
    lines.append("}")
    return "\n".join(lines) + "\n"


def render_rust_module(params: dict[str, Decimal]) -> str:
    """Render the Rust constants module consumed by safe-core-monorepo/crates/arkhe-rsi."""
    lines = [
        "//! Parâmetros canônicos de segurança AGI (gerado automaticamente).",
        "//!",
        "//! Fonte canônica: `agi_params.json`",
        "//! Gerador: `python3 tools/scripts/sync_agi_params.py --generate`",
        "//! NÃO EDITE MANUALMENTE — altere `agi_params.json` e execute o gerador.",
        "",
    ]
    for index, spec in enumerate(PARAM_REGISTRY):
        if index > 0:
            lines.append("")
        formatted = _format_decimal(params[spec.key])
        lines.append(f"/// {spec.doc}")
        lines.append(f"pub const {spec.rust_name}: f64 = {formatted};")

    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Wrapper fino que delega geração e validação de parâmetros AGI "
            "para sync_params.py --scope agi."
        )
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--generate",
        action="store_true",
        help=(
            "Gera lean-llm-agi/AGIParams.lean, lean-llm-agi/AGIKernelParams.lean, "
            "lean-llm-agi/agi_validators.h, arkhe-rsi-jax/agi_params.py e "
            "safe-core-monorepo/crates/arkhe-rsi/src/agi_params.rs a partir de agi_params.json."
        ),
    )
    mode.add_argument(
        "--check",
        action="store_true",
        help="Valida que os arquivos gerados, imports e hashes coincidem com agi_params.json.",
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=ROOT,
        help="Diretório raiz do repositório (padrão: raiz detectada automaticamente).",
    )
    parser.add_argument(
        "--skip-external-rsi",
        action="store_true",
        help=(
            "Permite pular explicitamente os alvos e consumidores externos de arkhe-rsi-jax/ "
            "em execuções locais sem o diretório (falha fechada por padrão)."
        ),
    )
    parser.add_argument(
        "--rsi-package-root",
        type=Path,
        default=None,
        help="Diretório do pacote arkhe-rsi-jax (falha fechada se ausente).",
    )
    parser.add_argument(
        "--require-rsi",
        action="store_true",
        help="Falha fechada se o pacote arkhe-rsi-jax estiver ausente.",
    )
    args = parser.parse_args(argv)

    scripts_dir = str(Path(__file__).resolve().parent)
    if scripts_dir not in sys.path:
        sys.path.insert(0, scripts_dir)
    import sync_params

    forwarded = ["--scope", "agi", "--root", str(args.root)]
    if args.skip_external_rsi:
        forwarded.append("--skip-external-rsi")
    if args.rsi_package_root is not None:
        forwarded.extend(["--rsi-package-root", str(args.rsi_package_root)])
    if args.require_rsi:
        forwarded.append("--require-rsi")
    if args.check:
        forwarded.append("--check")
    else:
        forwarded.append("--generate")
    return sync_params.main(forwarded)


if __name__ == "__main__":
    sys.exit(main())
