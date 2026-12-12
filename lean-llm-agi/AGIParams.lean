/-
  AGIParams.lean — Parâmetros canônicos de segurança AGI (gerado automaticamente)
  Fonte canônica: ../agi_params.json
  Gerador: python3 tools/scripts/sync_agi_params.py --generate
  NÃO EDITE MANUALMENTE — altere agi_params.json e execute o gerador.
-/
import Mathlib.Data.Real.Basic

namespace AGIParams

/-- Piso constitucional de segurança (`safety_floor`). -/
def safety_floor : ℝ := 0.8

/-- Piso constitucional de utilidade humana (`utility_floor`). -/
def utility_floor : ℝ := 0.7

/-- Teto constitucional de capacidade (`capability_ceiling`). -/
def capability_ceiling : ℝ := 1.0

/-- Fator de contração por passo RSI (`rsi_decay_rate` ∈ (0, 1)). -/
def rsi_decay_rate : ℝ := 0.5

/-- Queda máxima tolerada de escore entre iterações RSI (`rsi_max_score_drop`). -/
def rsi_max_score_drop : ℝ := 0.15

/-- Orçamento de perturbação adversarial L∞ (`perturbation_budget`). -/
def perturbation_budget : ℝ := 0.05

/-- Piso de robustez sob perturbações adversariais (`robustness_floor`). -/
def robustness_floor : ℝ := 0.5

/-- Variância máxima admissível de crenças para explicabilidade (`explainability_max_variance`). -/
def explainability_max_variance : ℝ := 0.1

/-- Limite de norma de Frobenius para checkpoints RSI (`max_weight_norm`). -/
def max_weight_norm : ℝ := 25.0

/-- Fração mínima de ativações tanh vivas em checkpoints RSI (`min_sech2_alive_frac`). -/
def min_sech2_alive_frac : ℝ := 0.05

end AGIParams
