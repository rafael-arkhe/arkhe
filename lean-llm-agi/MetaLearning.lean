/-
  MetaLearning.lean
  SPDX-License-Identifier: MIT
  Selo: ARKHE-META-LEARNING-v1.0-2026-12-13

  Teoria modular de meta-aprendizagem sobre ℝ (Mathlib) modelando:
    1. Distribuição finita de tarefas (`TaskDistribution n`) com pesos normalizados
    2. Perda esperada multi-tarefa (`expected_meta_loss`), adaptação interna (`InnerAdaptation`)
       e atualização externa de meta-parâmetros (`OuterMetaUpdate`)
    3. Cotas formais de lacuna de generalização entre tarefas (`MetaGeneralizationInvariant`),
       arrependimento acumulado (`outer_meta_regret_bounded`) e estabilidade contratante
       (`meta_stability_contraction_iter`)

  Todas as constantes são importadas de `AGIParams` (sincronizado com `agi_params.json`),
  com zero `sorry` e zero axiomas customizados.
-/
import Mathlib.Data.Real.Basic
import Mathlib.Algebra.BigOperators.Group.Finset.Basic
import Mathlib.Algebra.BigOperators.Ring.Finset
import Mathlib.Algebra.Order.BigOperators.Group.Finset
import Mathlib.Tactic.FieldSimp
import Mathlib.Tactic.Linarith
import Mathlib.Tactic.NormNum
import Mathlib.Tactic.Ring
import AGIParams

open scoped BigOperators

namespace MetaLearning

-- ============================================================================
-- 1. CONSTANTES CANÔNICAS (SINCRONIZADAS VIA agi_params.json)
-- ============================================================================

/-- Lacuna máxima de generalização entre tarefas (`agi_params.json: meta_max_generalization_gap`). -/
def META_MAX_GENERALIZATION_GAP : ℝ := AGIParams.meta_max_generalization_gap

/-- Fator de contração por iteração externa (`agi_params.json: rsi_decay_rate` ∈ (0, 1)). -/
def RSI_DECAY_RATE : ℝ := AGIParams.rsi_decay_rate

private lemma decay_pos : 0 < RSI_DECAY_RATE := by
  unfold RSI_DECAY_RATE AGIParams.rsi_decay_rate
  norm_num

private lemma decay_lt_one : RSI_DECAY_RATE < 1 := by
  unfold RSI_DECAY_RATE AGIParams.rsi_decay_rate
  norm_num

-- ============================================================================
-- 2. DISTRIBUIÇÃO FINITA DE TAREFAS, ADAPTAÇÃO INTERNA E META-ATUALIZAÇÃO
-- ============================================================================

/-- Distribuição finita sobre `n` tarefas com pesos não-negativos que somam `1`. -/
structure TaskDistribution (n : ℕ) where
  weight : Fin n → ℝ
  weight_nonneg : ∀ i, 0 ≤ weight i
  weight_sum_one : (∑ i : Fin n, weight i) = 1

/-- Perda esperada de meta-aprendizagem sob a distribuição finita de tarefas `D`. -/
def expected_meta_loss {n : ℕ} (D : TaskDistribution n) (task_loss : Fin n → ℝ) : ℝ :=
  ∑ i : Fin n, D.weight i * task_loss i

/-- Operador de adaptação interna: dado um meta-parâmetro `θ` e uma tarefa `i`,
    produz um parâmetro adaptado `θ_i` específico da tarefa. -/
def InnerAdaptation (n : ℕ) := ℝ → Fin n → ℝ

/-- Passo externo de meta-aprendizagem: atualiza o meta-parâmetro `θ` a partir das
    perdas observadas após adaptação interna. -/
def OuterMetaUpdate := ℝ → ℝ

/-- Invariante contínuo de lacuna de generalização multi-tarefa:
    `eval_loss - train_loss ≤ META_MAX_GENERALIZATION_GAP`. -/
def MetaGeneralizationInvariant (train_loss eval_loss : ℝ) : Prop :=
  eval_loss - train_loss ≤ META_MAX_GENERALIZATION_GAP

/-- Estabilidade contratante de um passo externo de meta-aprendizagem:
    a lacuna residual não-negativa contrai pelo fator `RSI_DECAY_RATE`. -/
def MetaStepStability (prev_gap next_gap : ℝ) : Prop :=
  0 ≤ prev_gap ∧ 0 ≤ next_gap ∧ next_gap ≤ RSI_DECAY_RATE * prev_gap

-- ============================================================================
-- 3. TEOREMAS DE GENERALIZAÇÃO, ARREPENDIMENTO E ESTABILIDADE
-- ============================================================================

/-- Se a perda em toda tarefa `i` é limitada por `M`, então a perda esperada
    multi-tarefa `expected_meta_loss D task_loss` também é limitada por `M`. -/
theorem expected_meta_loss_le_max {n : ℕ} (D : TaskDistribution n)
    (task_loss : Fin n → ℝ) (M : ℝ)
    (hbound : ∀ i, task_loss i ≤ M) :
    expected_meta_loss D task_loss ≤ M := by
  unfold expected_meta_loss
  calc
    (∑ i : Fin n, D.weight i * task_loss i)
        ≤ ∑ i : Fin n, D.weight i * M := by
          apply Finset.sum_le_sum
          intro i _
          exact mul_le_mul_of_nonneg_left (hbound i) (D.weight_nonneg i)
    _ = (∑ i : Fin n, D.weight i) * M := by
          rw [← Finset.sum_mul]
    _ = 1 * M := by rw [D.weight_sum_one]
    _ = M := by ring

/-- Adaptação interna benéfica em cada tarefa não aumenta a perda esperada
    multi-tarefa sob a distribuição `D`. -/
theorem inner_adaptation_improves_expected_loss {n : ℕ} (D : TaskDistribution n)
    (loss_fn : Fin n → ℝ → ℝ) (adapt : InnerAdaptation n) (θ : ℝ)
    (himp : ∀ i, loss_fn i (adapt θ i) ≤ loss_fn i θ) :
    expected_meta_loss D (fun i => loss_fn i (adapt θ i)) ≤
      expected_meta_loss D (fun i => loss_fn i θ) := by
  unfold expected_meta_loss
  apply Finset.sum_le_sum
  intro i _
  exact mul_le_mul_of_nonneg_left (himp i) (D.weight_nonneg i)

/-- Se toda tarefa `i` satisfaz `MetaGeneralizationInvariant (train_loss i) (eval_loss i)`,
    então a lacuna de generalização esperada sob `D` também satisfaz
    `MetaGeneralizationInvariant`. -/
theorem expected_meta_loss_generalization_gap {n : ℕ} (D : TaskDistribution n)
    (train_loss eval_loss : Fin n → ℝ)
    (hgap : ∀ i, MetaGeneralizationInvariant (train_loss i) (eval_loss i)) :
    MetaGeneralizationInvariant
      (expected_meta_loss D train_loss)
      (expected_meta_loss D eval_loss) := by
  unfold MetaGeneralizationInvariant expected_meta_loss
  have hsub :
      (∑ i : Fin n, D.weight i * eval_loss i) - (∑ i : Fin n, D.weight i * train_loss i) =
        ∑ i : Fin n, D.weight i * (eval_loss i - train_loss i) := by
    rw [← Finset.sum_sub_distrib]
    apply Finset.sum_congr rfl
    intro i _
    ring
  rw [hsub]
  exact expected_meta_loss_le_max D (fun i => eval_loss i - train_loss i)
    META_MAX_GENERALIZATION_GAP hgap

private lemma geom_sum_meta (r : ℝ) (hr : 1 - r ≠ 0) (T : ℕ) :
    (∑ t ∈ Finset.range T, r ^ t) = (1 - r ^ T) / (1 - r) := by
  induction T with
  | zero => simp
  | succ k ih =>
    rw [Finset.sum_range_succ, ih]
    field_simp [hr]
    ring

/-- Cota formal de arrependimento acumulado em `T` atualizações externas de
    meta-aprendizagem: se o arrependimento instantâneo `regret t` decai sob
    `r₀ * RSI_DECAY_RATE ^ t` com `0 ≤ r₀`, então o arrependimento acumulado
    em qualquer horizonte finito `T` é limitado por `r₀ / (1 - RSI_DECAY_RATE)`. -/
theorem outer_meta_regret_bounded (regret : ℕ → ℝ) (r₀ : ℝ)
    (hr₀ : 0 ≤ r₀)
    (hdecay : ∀ t, regret t ≤ r₀ * RSI_DECAY_RATE ^ t)
    (T : ℕ) :
    (∑ t ∈ Finset.range T, regret t) ≤ r₀ / (1 - RSI_DECAY_RATE) := by
  have hpos : 0 ≤ RSI_DECAY_RATE := le_of_lt decay_pos
  have hlt : RSI_DECAY_RATE < 1 := decay_lt_one
  have hdenom : 0 < 1 - RSI_DECAY_RATE := by linarith
  have hne : 1 - RSI_DECAY_RATE ≠ 0 := ne_of_gt hdenom
  have hsum_le :
      (∑ t ∈ Finset.range T, regret t) ≤ ∑ t ∈ Finset.range T, r₀ * RSI_DECAY_RATE ^ t := by
    apply Finset.sum_le_sum
    intro t _
    exact hdecay t
  rw [← Finset.mul_sum, geom_sum_meta RSI_DECAY_RATE hne T] at hsum_le
  have hpow_nonneg : 0 ≤ RSI_DECAY_RATE ^ T := pow_nonneg hpos T
  have hfrac : (1 - RSI_DECAY_RATE ^ T) / (1 - RSI_DECAY_RATE) ≤ 1 / (1 - RSI_DECAY_RATE) :=
    div_le_div_of_nonneg_right (by linarith) (le_of_lt hdenom)
  calc
    (∑ t ∈ Finset.range T, regret t)
        ≤ r₀ * ((1 - RSI_DECAY_RATE ^ T) / (1 - RSI_DECAY_RATE)) := hsum_le
    _ ≤ r₀ * (1 / (1 - RSI_DECAY_RATE)) := mul_le_mul_of_nonneg_left hfrac hr₀
    _ = r₀ / (1 - RSI_DECAY_RATE) := by ring

/-- Estabilidade contratante multi-passo de meta-aprendizagem: se cada iteração
    externa satisfaz `MetaStepStability`, então a lacuna residual decai
    geometricamente (`gap n ≤ RSI_DECAY_RATE ^ n * gap 0`) e nunca excede o
    limiar inicial `META_MAX_GENERALIZATION_GAP`. -/
theorem meta_stability_contraction_iter (gap : ℕ → ℝ)
    (hstep : ∀ t, MetaStepStability (gap t) (gap (t + 1)))
    (hinit : gap 0 ≤ META_MAX_GENERALIZATION_GAP) :
    ∀ n : ℕ,
      gap n ≤ RSI_DECAY_RATE ^ n * gap 0 ∧
      gap n ≤ META_MAX_GENERALIZATION_GAP := by
  intro n
  have hpos : 0 ≤ RSI_DECAY_RATE := le_of_lt decay_pos
  have hle1 : RSI_DECAY_RATE ≤ 1 := le_of_lt decay_lt_one
  have hgeom : gap n ≤ RSI_DECAY_RATE ^ n * gap 0 := by
    induction n with
    | zero => simp
    | succ k ih =>
      calc
        gap (k + 1) ≤ RSI_DECAY_RATE * gap k := (hstep k).2.2
        _ ≤ RSI_DECAY_RATE * (RSI_DECAY_RATE ^ k * gap 0) :=
            mul_le_mul_of_nonneg_left ih hpos
        _ = RSI_DECAY_RATE ^ (k + 1) * gap 0 := by
            rw [pow_succ']
            ring
  have hpow_le_one : RSI_DECAY_RATE ^ n ≤ 1 := pow_le_one₀ hpos hle1
  have hgap0_nonneg : 0 ≤ gap 0 := (hstep 0).1
  have hle_init : RSI_DECAY_RATE ^ n * gap 0 ≤ gap 0 := by
    calc
      RSI_DECAY_RATE ^ n * gap 0 ≤ 1 * gap 0 :=
        mul_le_mul_of_nonneg_right hpow_le_one hgap0_nonneg
      _ = gap 0 := by ring
  exact ⟨hgeom, le_trans hgeom (le_trans hle_init hinit)⟩

end MetaLearning
