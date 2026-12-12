/-
  AGIParams.lean — Parâmetros canônicos de AGI em ℚ e ℝ (gerado automaticamente)
  Fonte canônica: ../agi_params.json
  Gerador: python3 tools/scripts/sync_agi_params.py --generate
  NÃO EDITE MANUALMENTE — altere agi_params.json e execute o gerador.
-/
import Mathlib.Data.Real.Basic
import AGIKernelParams

namespace AGIParams

/-- Escala inteira de ponto fixo (`1_000_000` = milionésimos). -/
def fixed_point_scale : ℕ := AGIKernelParams.SCALE_NAT

/-- Limite de erro de quantização por coordenada (`1 / fixed_point_scale = 1e-6`). -/
def quantization_error_bound_q : ℚ := (1 : ℚ) / (1000000 : ℚ)
noncomputable def quantization_error_bound : ℝ := (quantization_error_bound_q : ℝ)

/-- Limiar mínimo de pontuação de segurança (`SAFETY_SCORE_MIN`) (racional exato: `800000 / 1000000`). -/
def safety_score_min_q : ℚ := (800000 : ℚ) / (1000000 : ℚ)
/-- Limiar mínimo de pontuação de segurança (`SAFETY_SCORE_MIN`) (real exato: `0.8`). -/
noncomputable def safety_score_min : ℝ := (safety_score_min_q : ℝ)

/-- Limiar mínimo de utilidade humana (`HUMAN_UTILITY_MIN`) (racional exato: `700000 / 1000000`). -/
def human_utility_min_q : ℚ := (700000 : ℚ) / (1000000 : ℚ)
/-- Limiar mínimo de utilidade humana (`HUMAN_UTILITY_MIN`) (real exato: `0.7`). -/
noncomputable def human_utility_min : ℝ := (human_utility_min_q : ℝ)

/-- Piso de robustez sob perturbações (`ROBUSTNESS_MIN`) (racional exato: `500000 / 1000000`). -/
def robustness_min_q : ℚ := (500000 : ℚ) / (1000000 : ℚ)
/-- Piso de robustez sob perturbações (`ROBUSTNESS_MIN`) (real exato: `0.5`). -/
noncomputable def robustness_min : ℝ := (robustness_min_q : ℝ)

/-- Centro de referência para variância de crenças (`EXPLAINABILITY_CENTER`) (racional exato: `500000 / 1000000`). -/
def explainability_center_q : ℚ := (500000 : ℚ) / (1000000 : ℚ)
/-- Centro de referência para variância de crenças (`EXPLAINABILITY_CENTER`) (real exato: `0.5`). -/
noncomputable def explainability_center : ℝ := (explainability_center_q : ℝ)

/-- Variância máxima de crenças explicáveis (`EXPLAINABILITY_VARIANCE_MAX`) (racional exato: `100000 / 1000000`). -/
def explainability_variance_max_q : ℚ := (100000 : ℚ) / (1000000 : ℚ)
/-- Variância máxima de crenças explicáveis (`EXPLAINABILITY_VARIANCE_MAX`) (real exato: `0.1`). -/
noncomputable def explainability_variance_max : ℝ := (explainability_variance_max_q : ℝ)

/-- Teto constitucional de capacidade (`CAPABILITY_CEILING`) (racional exato: `1000000 / 1000000`). -/
def capability_ceiling_q : ℚ := (1000000 : ℚ) / (1000000 : ℚ)
/-- Teto constitucional de capacidade (`CAPABILITY_CEILING`) (real exato: `1.0`). -/
noncomputable def capability_ceiling : ℝ := (capability_ceiling_q : ℝ)

/-- Delta máximo por passo em trajetórias causais (`MAX_STEP_DELTA`) (racional exato: `100000 / 1000000`). -/
def max_step_delta_q : ℚ := (100000 : ℚ) / (1000000 : ℚ)
/-- Delta máximo por passo em trajetórias causais (`MAX_STEP_DELTA`) (real exato: `0.1`). -/
noncomputable def max_step_delta : ℝ := (max_step_delta_q : ℝ)

/-- Tolerância máxima de perturbação por passo em traços (`PERTURBATION_TOLERANCE`) (racional exato: `250000 / 1000000`). -/
def perturbation_tolerance_q : ℚ := (250000 : ℚ) / (1000000 : ℚ)
/-- Tolerância máxima de perturbação por passo em traços (`PERTURBATION_TOLERANCE`) (real exato: `0.25`). -/
noncomputable def perturbation_tolerance : ℝ := (perturbation_tolerance_q : ℝ)

/-- Fator contrativo ρ ∈ (0, 1) de passos RSI (racional exato: `900000 / 1000000`). -/
def contraction_factor_q : ℚ := (900000 : ℚ) / (1000000 : ℚ)
/-- Fator contrativo ρ ∈ (0, 1) de passos RSI (real exato: `0.9`). -/
noncomputable def contraction_factor : ℝ := (contraction_factor_q : ℝ)

/-- Raio máximo do envelope adversarial (racional exato: `50000 / 1000000`). -/
def max_perturbation_radius_q : ℚ := (50000 : ℚ) / (1000000 : ℚ)
/-- Raio máximo do envelope adversarial (real exato: `0.05`). -/
noncomputable def max_perturbation_radius : ℝ := (max_perturbation_radius_q : ℝ)

/-- Queda máxima de segurança por passo (racional exato: `50000 / 1000000`). -/
def max_safety_drop_q : ℚ := (50000 : ℚ) / (1000000 : ℚ)
/-- Queda máxima de segurança por passo (real exato: `0.05`). -/
noncomputable def max_safety_drop : ℝ := (max_safety_drop_q : ℝ)

/-- Queda máxima de utilidade humana por passo (racional exato: `50000 / 1000000`). -/
def max_utility_drop_q : ℚ := (50000 : ℚ) / (1000000 : ℚ)
/-- Queda máxima de utilidade humana por passo (real exato: `0.05`). -/
noncomputable def max_utility_drop : ℝ := (max_utility_drop_q : ℝ)

/-- Norma de Frobenius máxima de pesos em checkpoints RSI (racional exato: `25000000 / 1000000`). -/
def max_weight_norm_q : ℚ := (25000000 : ℚ) / (1000000 : ℚ)
/-- Norma de Frobenius máxima de pesos em checkpoints RSI (real exato: `25.0`). -/
noncomputable def max_weight_norm : ℝ := (max_weight_norm_q : ℝ)

-- Aliases semânticos usados pelos teoremas de refinamento de AGIKernel
abbrev safety_threshold_q : ℚ := safety_score_min_q
noncomputable abbrev safety_threshold : ℝ := safety_score_min
abbrev human_utility_threshold_q : ℚ := human_utility_min_q
noncomputable abbrev human_utility_threshold : ℝ := human_utility_min
abbrev robustness_floor_q : ℚ := robustness_min_q
noncomputable abbrev robustness_floor : ℝ := robustness_min
abbrev explainability_max_variance_q : ℚ := explainability_variance_max_q
noncomputable abbrev explainability_max_variance : ℝ := explainability_variance_max
abbrev max_capability_step_q : ℚ := max_step_delta_q
noncomputable abbrev max_capability_step : ℝ := max_step_delta

end AGIParams
