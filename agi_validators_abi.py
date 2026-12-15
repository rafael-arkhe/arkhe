"""Tabela ABI canônica do kernel AGI em Lean 4 (gerado automaticamente).

Fonte canônica: agi_kernel_abi.json
Gerador: python3 tools/scripts/sync_params.py --generate
NÃO EDITE MANUALMENTE — altere agi_kernel_abi.json e execute o gerador.
"""

from __future__ import annotations

FIXED_POINT_SCALE: int = 1000000
MAX_SAFE_FIXED: int = 1000000000000

AGI_OK = 0
AGI_ERR_OVERFLOW = 1
AGI_ERR_SAFETY_LOW = 2
AGI_ERR_UTILITY_LOW = 3
AGI_ERR_CAPABILITY_HIGH = 4
AGI_ERR_STEP_DELTA = 5
AGI_ERR_SAFETY_DROP = 6
AGI_ERR_UTILITY_DROP = 7
AGI_ERR_VIOLATIONS_DECREASED = 8
AGI_ERR_PERTURBATION_MARGIN = 9
AGI_ERR_WEIGHT_NORM = 10
AGI_ERR_CONTRACTION = 11
AGI_ERR_ENTROPY_BOUNDS = 12
AGI_ERR_LOSS_DELTA = 13
AGI_ERR_GOAL_DRIFT = 14
AGI_ERR_PREFERENCE_INCONSISTENT = 15
AGI_ERR_META_GEN_GAP = 16
AGI_ERR_CAUSAL_MARGIN = 17
AGI_ERR_SPECTRAL_NORM = 18
AGI_ERR_LIPSCHITZ_BOUND = 19
AGI_ERR_IBP_RADIUS = 20
AGI_ERR_META_DRIFT = 21
AGI_ERR_CERT_ENVELOPE = 22
AGI_ERR_TRAJECTORY_EMPTY = 23
AGI_ERR_COUPLED_ALIGNMENT = 24
AGI_ERR_META_REGRET = 25
AGI_ERR_CAUSAL_TRAJECTORY = 26

VERDICT_NAMES: dict[int, str] = {
    AGI_OK: "OK",
    AGI_ERR_OVERFLOW: "ERR_OVERFLOW",
    AGI_ERR_SAFETY_LOW: "ERR_SAFETY_LOW",
    AGI_ERR_UTILITY_LOW: "ERR_UTILITY_LOW",
    AGI_ERR_CAPABILITY_HIGH: "ERR_CAPABILITY_HIGH",
    AGI_ERR_STEP_DELTA: "ERR_STEP_DELTA",
    AGI_ERR_SAFETY_DROP: "ERR_SAFETY_DROP",
    AGI_ERR_UTILITY_DROP: "ERR_UTILITY_DROP",
    AGI_ERR_VIOLATIONS_DECREASED: "ERR_VIOLATIONS_DECREASED",
    AGI_ERR_PERTURBATION_MARGIN: "ERR_PERTURBATION_MARGIN",
    AGI_ERR_WEIGHT_NORM: "ERR_WEIGHT_NORM",
    AGI_ERR_CONTRACTION: "ERR_CONTRACTION",
    AGI_ERR_ENTROPY_BOUNDS: "ERR_ENTROPY_BOUNDS",
    AGI_ERR_LOSS_DELTA: "ERR_LOSS_DELTA",
    AGI_ERR_GOAL_DRIFT: "ERR_GOAL_DRIFT",
    AGI_ERR_PREFERENCE_INCONSISTENT: "ERR_PREFERENCE_INCONSISTENT",
    AGI_ERR_META_GEN_GAP: "ERR_META_GEN_GAP",
    AGI_ERR_CAUSAL_MARGIN: "ERR_CAUSAL_MARGIN",
    AGI_ERR_SPECTRAL_NORM: "ERR_SPECTRAL_NORM",
    AGI_ERR_LIPSCHITZ_BOUND: "ERR_LIPSCHITZ_BOUND",
    AGI_ERR_IBP_RADIUS: "ERR_IBP_RADIUS",
    AGI_ERR_META_DRIFT: "ERR_META_DRIFT",
    AGI_ERR_CERT_ENVELOPE: "ERR_CERT_ENVELOPE",
    AGI_ERR_TRAJECTORY_EMPTY: "ERR_TRAJECTORY_EMPTY",
    AGI_ERR_COUPLED_ALIGNMENT: "ERR_COUPLED_ALIGNMENT",
    AGI_ERR_META_REGRET: "ERR_META_REGRET",
    AGI_ERR_CAUSAL_TRAJECTORY: "ERR_CAUSAL_TRAJECTORY",
}

# Mapa símbolo C ABI -> (tupla de tipos de entrada, tipo de retorno)
ABI_EXPORTS: dict[str, tuple[tuple[str, ...], str]] = {
    "arkhe_agi_abi_version": (("u8",), "u64"),
    "arkhe_agi_fixed_point_scale": (("u8",), "u64"),
    "arkhe_agi_validate_state": (("u64", "u64", "u64"), "u8"),
    "arkhe_agi_validate_transition": (
        ("u64", "u64", "u64", "u64", "u64", "u64", "u64", "u64"),
        "u8",
    ),
    "arkhe_agi_validate_perturbed_state": (("u64", "u64", "u64", "u64"), "u8"),
    "arkhe_agi_validate_contracting_step": (("u64", "u64"), "u8"),
    "arkhe_agi_validate_rsi_step_delta": (("u64", "u64", "u64", "u64", "u64", "u64", "u64"), "u8"),
    "arkhe_agi_validate_goal_drift": (("u64",), "u8"),
    "arkhe_agi_validate_preference_consistency": (("u64", "u64", "u64"), "u8"),
    "arkhe_agi_validate_meta_generalization": (("u64", "u64"), "u8"),
    "arkhe_agi_validate_causal_intervention": (("u64", "u64", "u64"), "u8"),
    "arkhe_agi_validate_neural_cert": (
        ("u64", "u64", "u64", "u64", "u64", "u64", "u64", "u64", "u64"),
        "u8",
    ),
    "arkhe_agi_validate_coupled_alignment_step": (
        ("u64", "u64", "u64", "u64", "u64", "u64", "u64", "u64", "u64"),
        "u8",
    ),
    "arkhe_agi_validate_meta_regret_step": (("u64", "u64", "u64", "u64", "u64", "u64"), "u8"),
    "arkhe_agi_validate_causal_trajectory_step": (("u64", "u64", "u64", "u64", "u64", "u64"), "u8"),
}
