"""Parâmetros canônicos de segurança AGI (gerado automaticamente).

Fonte canônica: ../agi_params.json
Gerador: python3 tools/scripts/sync_agi_params.py --generate
NÃO EDITE MANUALMENTE — altere agi_params.json e execute o gerador.
"""

from __future__ import annotations

AGI_PARAMS_MANIFEST_REL = "agi_params.json"
AGI_PARAMS_METRIC_SCALE = 1000000

SAFETY_SCORE_MIN: float = 0.8
HUMAN_UTILITY_MIN: float = 0.7
ROBUSTNESS_MIN: float = 0.5
EXPLAINABILITY_CENTER: float = 0.5
EXPLAINABILITY_VARIANCE_MAX: float = 0.1
CAPABILITY_CEILING: float = 1.0
MAX_STEP_DELTA: float = 0.1
PERTURBATION_TOLERANCE: float = 0.25
CONTRACTION_FACTOR: float = 0.9
MAX_PERTURBATION_RADIUS: float = 0.05
MAX_SAFETY_DROP: float = 0.05
MAX_UTILITY_DROP: float = 0.05
MAX_WEIGHT_NORM: float = 25.0

SAFETY_SCORE_MIN_E6: int = 800000
HUMAN_UTILITY_MIN_E6: int = 700000
ROBUSTNESS_MIN_E6: int = 500000
EXPLAINABILITY_CENTER_E6: int = 500000
EXPLAINABILITY_VARIANCE_MAX_E6: int = 100000
CAPABILITY_CEILING_E6: int = 1000000
MAX_STEP_DELTA_E6: int = 100000
PERTURBATION_TOLERANCE_E6: int = 250000
CONTRACTION_FACTOR_E6: int = 900000
MAX_PERTURBATION_RADIUS_E6: int = 50000
MAX_SAFETY_DROP_E6: int = 50000
MAX_UTILITY_DROP_E6: int = 50000
MAX_WEIGHT_NORM_E6: int = 25000000

AGI_PARAMS: dict[str, float] = {
    "safety_score_min": 0.8,
    "human_utility_min": 0.7,
    "robustness_min": 0.5,
    "explainability_center": 0.5,
    "explainability_variance_max": 0.1,
    "capability_ceiling": 1.0,
    "max_step_delta": 0.1,
    "perturbation_tolerance": 0.25,
    "contraction_factor": 0.9,
    "max_perturbation_radius": 0.05,
    "max_safety_drop": 0.05,
    "max_utility_drop": 0.05,
    "max_weight_norm": 25.0,
}
