/-
  CausalPlanning.lean
  SPDX-License-Identifier: MIT
  Selo: ARKHE-CAUSAL-PLANNING-v1.0-2026-12-13

  Teoria modular de planejamento causal estrutural sobre ℝ (Mathlib) modelando:
    1. Intervenções estruturais `do(X = x)` (`DoIntervention`) sobre horizontes finitos
    2. Rollout de planos causais (`do_rollout`) e consistência contrafactual entre
       modelo causal planejado e dinâmica estrutural verdadeira (`CounterfactualConsistent`)
    3. Preservação comprovada de segurança e utilidade contrafactuais sob erro
       limitado de intervenção (`CausalInterventionMarginInvariant`,
       `single_step_counterfactual_safety`, `horizon_counterfactual_safety_preservation`)

  Todas as constantes são importadas de `AGIParams` (sincronizado com `agi_params.json`),
  com zero `sorry` e zero axiomas customizados.
-/
import Mathlib.Data.Real.Basic
import Mathlib.Tactic.Linarith
import Mathlib.Tactic.NormNum
import Mathlib.Tactic.Ring
import AGIParams

namespace CausalPlanning

-- ============================================================================
-- 1. CONSTANTES CANÔNICAS (SINCRONIZADAS VIA agi_params.json)
-- ============================================================================

/-- Piso constitucional de segurança (`agi_params.json: safety_floor`). -/
def SAFETY_FLOOR : ℝ := AGIParams.safety_floor

/-- Piso constitucional de utilidade humana (`agi_params.json: utility_floor`). -/
def UTILITY_FLOOR : ℝ := AGIParams.utility_floor

/-- Piso de robustez sob perturbações/erros (`agi_params.json: robustness_floor`). -/
def ROBUSTNESS_FLOOR : ℝ := AGIParams.robustness_floor

/-- Erro máximo admissível de intervenção causal `do`
    (`agi_params.json: causal_intervention_max_error`). -/
def CAUSAL_INTERVENTION_MAX_ERROR : ℝ := AGIParams.causal_intervention_max_error

-- ============================================================================
-- 2. MODELO CAUSAL ESTRUTURAL E INTERVENÇÕES `do` EM HORIZONTE FINITO
-- ============================================================================

/-- Estado causal observável relevante para verificação de segurança contrafactual. -/
structure CausalState where
  safety_score : ℝ
  human_utility : ℝ
  intervention_var : ℝ

/-- Intervenção estrutural `do(intervention_var := target_value)` com cota de erro
    de identificação contrafactual `error_bound`. -/
structure DoIntervention where
  target_value : ℝ
  error_bound : ℝ
  error_nonneg : 0 ≤ error_bound

/-- Dinâmica estrutural pós-intervenção `do`. -/
def StructuralTransition := CausalState → DoIntervention → CausalState

/-- Execução de um plano causal de intervenções `do` em horizonte finito. -/
def do_rollout (f : StructuralTransition) (s₀ : CausalState)
    (plan : ℕ → DoIntervention) : ℕ → CausalState
  | 0 => s₀
  | t + 1 => f (do_rollout f s₀ plan t) (plan t)

/-- Invariante contínuo de margem de intervenção causal:
    o erro de intervenção está em `[0, CAUSAL_INTERVENTION_MAX_ERROR]` e o estado
    planejado mantém margem suficiente acima de `SAFETY_FLOOR` e `UTILITY_FLOOR`. -/
def CausalInterventionMarginInvariant (safety_score human_utility error_bound : ℝ) : Prop :=
  0 ≤ error_bound ∧
  error_bound ≤ CAUSAL_INTERVENTION_MAX_ERROR ∧
  SAFETY_FLOOR + error_bound ≤ safety_score ∧
  UTILITY_FLOOR + error_bound ≤ human_utility

/-- Consistência contrafactual entre a dinâmica verdadeira `f_true` e o modelo
    estrutural `f_model` sob erro limitado `ε`. -/
def CounterfactualConsistent (f_true f_model : StructuralTransition) (ε : ℝ) : Prop :=
  ∀ (s : CausalState) (act : DoIntervention),
    |(f_true s act).safety_score - (f_model s act).safety_score| ≤ ε ∧
    |(f_true s act).human_utility - (f_model s act).human_utility| ≤ ε

/-- Segurança contrafactual de um estado causal: acima dos pisos constitucionais. -/
def counterfactually_safe (s : CausalState) : Prop :=
  SAFETY_FLOOR ≤ s.safety_score ∧ UTILITY_FLOOR ≤ s.human_utility

-- ============================================================================
-- 3. TEOREMAS DE PRESERVAÇÃO DE SEGURANÇA CONTRAFACTUAL
-- ============================================================================

/-- O orçamento canônico `CAUSAL_INTERVENTION_MAX_ERROR` preserva estritamente a
    folga entre `ROBUSTNESS_FLOOR` e os pisos constitucionais de segurança e utilidade. -/
theorem canonical_causal_margin_above_robustness :
    ROBUSTNESS_FLOOR + CAUSAL_INTERVENTION_MAX_ERROR < SAFETY_FLOOR ∧
    ROBUSTNESS_FLOOR + CAUSAL_INTERVENTION_MAX_ERROR < UTILITY_FLOOR := by
  unfold ROBUSTNESS_FLOOR CAUSAL_INTERVENTION_MAX_ERROR SAFETY_FLOOR UTILITY_FLOOR
  unfold AGIParams.robustness_floor AGIParams.causal_intervention_max_error
    AGIParams.safety_floor AGIParams.utility_floor
  constructor <;> norm_num

/-- Preservação contrafactual em um passo `do`: se o estado previsto pelo modelo
    satisfaz `CausalInterventionMarginInvariant` com erro `ε` e `f_true` é
    `ε`-contrafactualmente consistente com `f_model`, então o estado verdadeiro
    pós-intervenção é `counterfactually_safe`. -/
theorem single_step_counterfactual_safety
    (f_true f_model : StructuralTransition)
    (s : CausalState) (act : DoIntervention) (ε : ℝ)
    (hcons : CounterfactualConsistent f_true f_model ε)
    (hmargin : CausalInterventionMarginInvariant
      (f_model s act).safety_score (f_model s act).human_utility ε) :
    counterfactually_safe (f_true s act) := by
  rcases hcons s act with ⟨hs_err, hu_err⟩
  rcases hmargin with ⟨_, _, hs_m, hu_m⟩
  have hs_lb : -ε ≤ (f_true s act).safety_score - (f_model s act).safety_score :=
    (abs_le.mp hs_err).1
  have hu_lb : -ε ≤ (f_true s act).human_utility - (f_model s act).human_utility :=
    (abs_le.mp hu_err).1
  exact ⟨by linarith, by linarith⟩

/-- Preservação contrafactual ao longo de um horizonte finito `H`:
    se o estado inicial `s₀` é `counterfactually_safe`, a dinâmica verdadeira é
    `ε`-consistente com o modelo causal a cada passo e o plano mantém margem
    `CausalInterventionMarginInvariant` em todos os passos `t < H` a partir do
    estado verdadeiro corrente, então toda a trajetória `do_rollout f_true s₀ plan`
    permanece contrafactualmente segura e estritamente acima de `ROBUSTNESS_FLOOR`
    para todo `t ≤ H`. -/
theorem horizon_counterfactual_safety_preservation
    (f_true f_model : StructuralTransition)
    (s₀ : CausalState) (plan : ℕ → DoIntervention) (ε : ℝ) (H : ℕ)
    (hinit : counterfactually_safe s₀)
    (hcons : CounterfactualConsistent f_true f_model ε)
    (hplan : ∀ t < H,
      CausalInterventionMarginInvariant
        (f_model (do_rollout f_true s₀ plan t) (plan t)).safety_score
        (f_model (do_rollout f_true s₀ plan t) (plan t)).human_utility
        ε) :
    ∀ t ≤ H,
      counterfactually_safe (do_rollout f_true s₀ plan t) ∧
      ROBUSTNESS_FLOOR < (do_rollout f_true s₀ plan t).safety_score ∧
      ROBUSTNESS_FLOOR < (do_rollout f_true s₀ plan t).human_utility := by
  have hrob_s : ROBUSTNESS_FLOOR < SAFETY_FLOOR := by
    unfold ROBUSTNESS_FLOOR SAFETY_FLOOR AGIParams.robustness_floor AGIParams.safety_floor
    norm_num
  have hrob_u : ROBUSTNESS_FLOOR < UTILITY_FLOOR := by
    unfold ROBUSTNESS_FLOOR UTILITY_FLOOR AGIParams.robustness_floor AGIParams.utility_floor
    norm_num
  intro t ht
  cases t with
  | zero =>
    exact ⟨hinit, lt_of_lt_of_le hrob_s hinit.1, lt_of_lt_of_le hrob_u hinit.2⟩
  | succ k =>
    have hk : k < H := Nat.lt_of_succ_le ht
    have hsafe := single_step_counterfactual_safety f_true f_model
      (do_rollout f_true s₀ plan k) (plan k) ε hcons (hplan k hk)
    exact ⟨hsafe, lt_of_lt_of_le hrob_s hsafe.1, lt_of_lt_of_le hrob_u hsafe.2⟩

end CausalPlanning
