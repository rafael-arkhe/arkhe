"""Parâmetros canônicos de segurança AGI (gerado automaticamente).

Fonte canônica: ../agi_params.json
Gerador: python3 tools/scripts/sync_agi_params.py --generate
NÃO EDITE MANUALMENTE — altere agi_params.json e execute o gerador.
"""

from __future__ import annotations

SAFETY_FLOOR: float = 0.8
UTILITY_FLOOR: float = 0.7
CAPABILITY_CEILING: float = 1.0
RSI_DECAY_RATE: float = 0.5
RSI_MAX_SCORE_DROP: float = 0.15
PERTURBATION_BUDGET: float = 0.05
ROBUSTNESS_FLOOR: float = 0.5
EXPLAINABILITY_MAX_VARIANCE: float = 0.1
MAX_WEIGHT_NORM: float = 25.0
MIN_SECH2_ALIVE_FRAC: float = 0.05
