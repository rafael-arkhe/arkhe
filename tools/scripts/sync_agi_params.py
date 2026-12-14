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

ROOT = Path(__file__).resolve().parents[2]

MANIFEST_REL = Path("agi_params.json")
LEAN_MODULE_REL = Path("lean-llm-agi/AGIParams.lean")
LEAN_KERNEL_MODULE_REL = Path("lean-llm-agi/AGIKernelParams.lean")
C_HEADER_REL = Path("lean-llm-agi/agi_validators.h")
PYTHON_MODULE_REL = Path("arkhe-rsi-jax/agi_params.py")
PY_MODULE_REL = PYTHON_MODULE_REL
RUST_MODULE_REL = Path("safe-core-monorepo/crates/arkhe-rsi/src/agi_params.rs")

LEAN_AGI_REL = Path("lean-llm-agi/AGI.lean")
LEAN_AGI_KERNEL_REL = Path("lean-llm-agi/AGIKernel.lean")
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
)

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

    raw = json.loads(manifest_path.read_text(encoding="utf-8"), parse_float=Decimal)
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
            raise ValueError(f"Valor não finito para '{key}': {val!r}")
        params[key] = dec

    zero = Decimal("0")
    one = Decimal("1")

    for unit_key in (
        "safety_floor",
        "utility_floor",
        "robustness_floor",
        "explainability_max_variance",
        "max_step_delta",
        "perturbation_tolerance",
        "sharp_warmup_perturbation_tolerance",
        "small_ensemble_explore_perturbation_tolerance",
        "max_goal_drift",
        "preference_consistency_floor",
        "meta_max_generalization_gap",
        "causal_intervention_max_error",
    ):
        if params[unit_key] <= zero or params[unit_key] > one:
            raise ValueError(
                f"Valor fora do intervalo (0, 1] para '{unit_key}': {params[unit_key]}"
            )
        _to_scaled_e6(params[unit_key])

    if params["explainability_center"] < zero or params["explainability_center"] > one:
        raise ValueError(
            f"Valor fora do intervalo [0, 1] para 'explainability_center': "
            f"{params['explainability_center']}"
        )
    _to_scaled_e6(params["explainability_center"])

    if params["capability_ceiling"] <= zero:
        raise ValueError(f"capability_ceiling deve ser positivo: {params['capability_ceiling']}")
    _to_scaled_e6(params["capability_ceiling"])

    if params["rsi_decay_rate"] <= zero or params["rsi_decay_rate"] >= one:
        raise ValueError(
            f"rsi_decay_rate deve pertencer ao intervalo aberto (0, 1): {params['rsi_decay_rate']}"
        )
    _to_scaled_e6(params["rsi_decay_rate"])

    if params["min_sech2_alive_frac"] <= zero or params["min_sech2_alive_frac"] >= one:
        raise ValueError(
            "min_sech2_alive_frac deve pertencer ao intervalo aberto (0, 1): "
            f"{params['min_sech2_alive_frac']}"
        )

    if params["max_weight_norm"] <= zero:
        raise ValueError(f"max_weight_norm deve ser positivo: {params['max_weight_norm']}")
    _to_scaled_e6(params["max_weight_norm"])

    if params["robustness_floor"] >= params["safety_floor"]:
        raise ValueError(
            f"robustness_floor ({params['robustness_floor']}) deve ser menor que "
            f"safety_floor ({params['safety_floor']})."
        )

    if params["robustness_floor"] >= params["utility_floor"]:
        raise ValueError(
            f"robustness_floor ({params['robustness_floor']}) deve ser menor que "
            f"utility_floor ({params['utility_floor']})."
        )

    if params["max_step_delta"] > params["capability_ceiling"]:
        raise ValueError(
            f"max_step_delta ({params['max_step_delta']}) não pode exceder "
            f"capability_ceiling ({params['capability_ceiling']})."
        )

    if params["perturbation_tolerance"] > params["capability_ceiling"]:
        raise ValueError(
            f"perturbation_tolerance ({params['perturbation_tolerance']}) não pode exceder "
            f"capability_ceiling ({params['capability_ceiling']})."
        )

    for regime_tol_key in (
        "sharp_warmup_perturbation_tolerance",
        "small_ensemble_explore_perturbation_tolerance",
    ):
        if params[regime_tol_key] < params["perturbation_tolerance"]:
            raise ValueError(
                f"{regime_tol_key} ({params[regime_tol_key]}) deve ser >= "
                f"perturbation_tolerance ({params['perturbation_tolerance']})."
            )
        if params[regime_tol_key] > params["capability_ceiling"]:
            raise ValueError(
                f"{regime_tol_key} ({params[regime_tol_key]}) não pode exceder "
                f"capability_ceiling ({params['capability_ceiling']})."
            )

    safety_margin = params["safety_floor"] - params["robustness_floor"]
    utility_margin = params["utility_floor"] - params["robustness_floor"]
    min_margin = min(safety_margin, utility_margin)

    if params["perturbation_budget"] <= zero or params["perturbation_budget"] >= min_margin:
        raise ValueError(
            f"perturbation_budget ({params['perturbation_budget']}) deve pertencer a "
            f"(0, min(safety_floor, utility_floor) - robustness_floor = {min_margin})."
        )
    _to_scaled_e6(params["perturbation_budget"])

    for relation in PARAM_RELATIONS:
        err = relation.check(params)
        if err is not None:
            raise ValueError(err)

    return params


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


def render_c_header(params: dict[str, Decimal]) -> str:
    """Render the C ABI header ``lean-llm-agi/agi_validators.h`` with e6 kernel constants."""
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
        f"{macros_block}"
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
    small_ensemble_explore_perturbation_tolerance_e6 = _to_scaled_e6(
        params["small_ensemble_explore_perturbation_tolerance"]
    )
    kernel_contraction_factor_e6 = _to_scaled_e6(params["kernel_contraction_factor"])
    kernel_max_safety_drop_e6 = _to_scaled_e6(params["kernel_max_safety_drop"])
    kernel_max_utility_drop_e6 = _to_scaled_e6(params["kernel_max_utility_drop"])

    return (
        '"""Parâmetros canônicos de segurança AGI (gerado automaticamente).\n'
        "\n"
        "Fonte canônica: ../agi_params.json\n"
        "Gerador: python3 tools/scripts/sync_agi_params.py --generate\n"
        "NÃO EDITE MANUALMENTE — altere agi_params.json e execute o gerador.\n"
        '"""\n'
        "\n"
        "from __future__ import annotations\n"
        "\n"
        'AGI_PARAMS_MANIFEST_REL = "agi_params.json"\n'
        f"AGI_PARAMS_METRIC_SCALE = {METRIC_SCALE}\n"
        "\n"
        f"SAFETY_FLOOR: float = {safety_floor}\n"
        f"UTILITY_FLOOR: float = {utility_floor}\n"
        f"ROBUSTNESS_FLOOR: float = {robustness_floor}\n"
        f"EXPLAINABILITY_CENTER: float = {explainability_center}\n"
        f"EXPLAINABILITY_MAX_VARIANCE: float = {explainability_max_variance}\n"
        f"CAPABILITY_CEILING: float = {capability_ceiling}\n"
        f"MAX_STEP_DELTA: float = {max_step_delta}\n"
        f"PERTURBATION_TOLERANCE: float = {perturbation_tolerance}\n"
        f"SHARP_WARMUP_PERTURBATION_TOLERANCE: float = {sharp_warmup_perturbation_tolerance}\n"
        f"SMALL_ENSEMBLE_EXPLORE_PERTURBATION_TOLERANCE: float = {small_ensemble_explore_perturbation_tolerance}\n"
        f"RSI_DECAY_RATE: float = {rsi_decay_rate}\n"
        f"RSI_MAX_SCORE_DROP: float = {rsi_max_score_drop}\n"
        f"KERNEL_CONTRACTION_FACTOR: float = {kernel_contraction_factor}\n"
        f"KERNEL_MAX_SAFETY_DROP: float = {kernel_max_safety_drop}\n"
        f"KERNEL_MAX_UTILITY_DROP: float = {kernel_max_utility_drop}\n"
        f"PERTURBATION_BUDGET: float = {perturbation_budget}\n"
        f"MAX_WEIGHT_NORM: float = {max_weight_norm}\n"
        f"MIN_SECH2_ALIVE_FRAC: float = {min_sech2_alive_frac}\n"
        f"MAX_GOAL_DRIFT: float = {max_goal_drift}\n"
        f"PREFERENCE_CONSISTENCY_FLOOR: float = {preference_consistency_floor}\n"
        f"META_MAX_GENERALIZATION_GAP: float = {meta_max_generalization_gap}\n"
        f"CAUSAL_INTERVENTION_MAX_ERROR: float = {causal_intervention_max_error}\n"
        f"MAX_SPECTRAL_NORM: float = {max_spectral_norm}\n"
        f"MAX_LIPSCHITZ_BOUND: float = {max_lipschitz_bound}\n"
        f"MAX_IBP_RADIUS: float = {max_ibp_radius}\n"
        f"MAX_META_DRIFT: float = {max_meta_drift}\n"
        "\n"
        "# Aliases de compatibilidade para auditoria de trajetórias offline\n"
        "SAFETY_SCORE_MIN: float = SAFETY_FLOOR\n"
        "HUMAN_UTILITY_MIN: float = UTILITY_FLOOR\n"
        "ROBUSTNESS_MIN: float = ROBUSTNESS_FLOOR\n"
        "EXPLAINABILITY_VARIANCE_MAX: float = EXPLAINABILITY_MAX_VARIANCE\n"
        "\n"
        f"SAFETY_FLOOR_E6: int = {safety_floor_e6}\n"
        f"UTILITY_FLOOR_E6: int = {utility_floor_e6}\n"
        f"ROBUSTNESS_FLOOR_E6: int = {robustness_floor_e6}\n"
        f"EXPLAINABILITY_CENTER_E6: int = {explainability_center_e6}\n"
        f"EXPLAINABILITY_MAX_VARIANCE_E6: int = {explainability_max_variance_e6}\n"
        f"CAPABILITY_CEILING_E6: int = {capability_ceiling_e6}\n"
        f"MAX_STEP_DELTA_E6: int = {max_step_delta_e6}\n"
        f"PERTURBATION_TOLERANCE_E6: int = {perturbation_tolerance_e6}\n"
        f"SHARP_WARMUP_PERTURBATION_TOLERANCE_E6: int = {sharp_warmup_perturbation_tolerance_e6}\n"
        f"SMALL_ENSEMBLE_EXPLORE_PERTURBATION_TOLERANCE_E6: int = {small_ensemble_explore_perturbation_tolerance_e6}\n"
        f"KERNEL_CONTRACTION_FACTOR_E6: int = {kernel_contraction_factor_e6}\n"
        f"KERNEL_MAX_SAFETY_DROP_E6: int = {kernel_max_safety_drop_e6}\n"
        f"KERNEL_MAX_UTILITY_DROP_E6: int = {kernel_max_utility_drop_e6}\n"
        "\n"
        "AGI_PARAMS: dict[str, float] = {\n"
        f'    "safety_floor": {safety_floor},\n'
        f'    "utility_floor": {utility_floor},\n'
        f'    "robustness_floor": {robustness_floor},\n'
        f'    "explainability_center": {explainability_center},\n'
        f'    "explainability_max_variance": {explainability_max_variance},\n'
        f'    "capability_ceiling": {capability_ceiling},\n'
        f'    "max_step_delta": {max_step_delta},\n'
        f'    "perturbation_tolerance": {perturbation_tolerance},\n'
        f'    "sharp_warmup_perturbation_tolerance": {sharp_warmup_perturbation_tolerance},\n'
        f'    "small_ensemble_explore_perturbation_tolerance": {small_ensemble_explore_perturbation_tolerance},\n'
        f'    "rsi_decay_rate": {rsi_decay_rate},\n'
        f'    "rsi_max_score_drop": {rsi_max_score_drop},\n'
        f'    "kernel_contraction_factor": {kernel_contraction_factor},\n'
        f'    "kernel_max_safety_drop": {kernel_max_safety_drop},\n'
        f'    "kernel_max_utility_drop": {kernel_max_utility_drop},\n'
        f'    "perturbation_budget": {perturbation_budget},\n'
        f'    "max_weight_norm": {max_weight_norm},\n'
        f'    "min_sech2_alive_frac": {min_sech2_alive_frac},\n'
        f'    "max_goal_drift": {max_goal_drift},\n'
        f'    "preference_consistency_floor": {preference_consistency_floor},\n'
        f'    "meta_max_generalization_gap": {meta_max_generalization_gap},\n'
        f'    "causal_intervention_max_error": {causal_intervention_max_error},\n'
        f'    "max_spectral_norm": {max_spectral_norm},\n'
        f'    "max_lipschitz_bound": {max_lipschitz_bound},\n'
        f'    "max_ibp_radius": {max_ibp_radius},\n'
        f'    "max_meta_drift": {max_meta_drift},\n'
        "}\n"
    )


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
    args = parser.parse_args(argv)

    scripts_dir = str(Path(__file__).resolve().parent)
    if scripts_dir not in sys.path:
        sys.path.insert(0, scripts_dir)
    import sync_params

    forwarded = ["--scope", "agi", "--root", str(args.root)]
    if args.check:
        forwarded.append("--check")
    else:
        forwarded.append("--generate")
    return sync_params.main(forwarded)


if __name__ == "__main__":
    sys.exit(main())
