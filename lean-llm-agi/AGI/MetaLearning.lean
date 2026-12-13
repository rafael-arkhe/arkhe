/-
  AGI/MetaLearning.lean
  SPDX-License-Identifier: MIT
  Selo: ARKHE-AGI-v3.1-2026-12-13

  Formalização de meta-aprendizagem sobre distribuições finitas de tarefas (`Fin K`)
  com cotas de arrependimento esperado acumulado e transferência sob mudança de
  distribuição de tarefas (task shift) medidas pela distância L1 (variação total).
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

namespace AGI

/-- Distribuição discreta de probabilidade sobre um conjunto finito de `K` tarefas. -/
structure TaskDistribution (K : ℕ) where
  prob : Fin K → ℝ
  prob_nonneg : ∀ i, 0 ≤ prob i
  prob_sum_one : ∑ i : Fin K, prob i = 1

/-- Modelo de meta-aprendizagem sobre `K` tarefas: perda por tarefa ao longo dos passos
    de adaptação `t : ℕ` e perda ótima de referência `opt_loss`. -/
structure MetaTaskModel (K : ℕ) where
  loss : Fin K → ℕ → ℝ
  opt_loss : Fin K → ℝ

/-- Arrependimento instantâneo na tarefa `i` no passo `t`. -/
def task_regret {K : ℕ} (M : MetaTaskModel K) (i : Fin K) (t : ℕ) : ℝ :=
  M.loss i t - M.opt_loss i

/-- Arrependimento esperado instantâneo sob a distribuição de tarefas `D` no passo `t`. -/
def expected_regret {K : ℕ} (D : TaskDistribution K) (M : MetaTaskModel K) (t : ℕ) : ℝ :=
  ∑ i : Fin K, D.prob i * task_regret M i t

/-- Arrependimento esperado acumulado ao longo de um horizonte finito `N`. -/
def cumulative_expected_regret {K : ℕ} (D : TaskDistribution K) (M : MetaTaskModel K) (N : ℕ) : ℝ :=
  ∑ t ∈ Finset.range N, expected_regret D M t

/-- Distância L1 (dobro da distância de variação total) entre duas distribuições
    finitas de tarefas. -/
noncomputable def task_dist_l1 {K : ℕ} (D₁ D₂ : TaskDistribution K) : ℝ :=
  ∑ i : Fin K, |D₁.prob i - D₂.prob i|

/-- A distância L1 entre distribuições de tarefas é não-negativa. -/
theorem task_dist_l1_nonneg {K : ℕ} (D₁ D₂ : TaskDistribution K) :
    0 ≤ task_dist_l1 D₁ D₂ := by
  unfold task_dist_l1
  exact Finset.sum_nonneg (fun i _ => abs_nonneg _)

/-- A distância L1 de uma distribuição a si mesma é zero. -/
theorem task_dist_l1_self {K : ℕ} (D : TaskDistribution K) :
    task_dist_l1 D D = 0 := by
  simp [task_dist_l1]

/-- A distância L1 entre distribuições de tarefas é simétrica. -/
theorem task_dist_l1_symm {K : ℕ} (D₁ D₂ : TaskDistribution K) :
    task_dist_l1 D₁ D₂ = task_dist_l1 D₂ D₁ := by
  unfold task_dist_l1
  apply Finset.sum_congr rfl
  intro i _
  exact abs_sub_comm _ _

/-- A distância L1 entre quaisquer duas distribuições de probabilidade é limitada por 2. -/
theorem task_dist_l1_le_two {K : ℕ} (D₁ D₂ : TaskDistribution K) :
    task_dist_l1 D₁ D₂ ≤ 2 := by
  unfold task_dist_l1
  calc
    ∑ i : Fin K, |D₁.prob i - D₂.prob i|
        ≤ ∑ i : Fin K, (|D₁.prob i| + |D₂.prob i|) := by
          apply Finset.sum_le_sum
          intro i _
          exact abs_sub _ _
    _ = (∑ i : Fin K, D₁.prob i) + (∑ i : Fin K, D₂.prob i) := by
          rw [Finset.sum_add_distrib]
          congr 1
          · apply Finset.sum_congr rfl
            intro i _
            exact abs_of_nonneg (D₁.prob_nonneg i)
          · apply Finset.sum_congr rfl
            intro i _
            exact abs_of_nonneg (D₂.prob_nonneg i)
    _ = 2 := by
          rw [D₁.prob_sum_one, D₂.prob_sum_one]
          norm_num

/-- Soma geométrica fechada sobre `ℝ` para `r ≠ 1`. -/
theorem meta_geom_sum_real (r : ℝ) (hr : 1 - r ≠ 0) (N : ℕ) :
    (∑ t ∈ Finset.range N, r ^ t) = (1 - r ^ N) / (1 - r) := by
  induction N with
  | zero => simp
  | succ k ih =>
    rw [Finset.sum_range_succ, ih]
    field_simp [hr]
    ring

/-- Cota superior da soma geométrica ponderada para `0 ≤ r < 1` e `0 ≤ c`. -/
theorem meta_geom_series_le (c r : ℝ) (hc : 0 ≤ c) (hr0 : 0 ≤ r) (hr1 : r < 1) (N : ℕ) :
    (∑ t ∈ Finset.range N, c * r ^ t) ≤ c / (1 - r) := by
  have hdenom : 0 < 1 - r := by linarith
  have hne : 1 - r ≠ 0 := ne_of_gt hdenom
  rw [← Finset.mul_sum, meta_geom_sum_real r hne N]
  have hpow : 0 ≤ r ^ N := pow_nonneg hr0 N
  have hfrac : (1 - r ^ N) / (1 - r) ≤ 1 / (1 - r) :=
    div_le_div_of_nonneg_right (by linarith) (le_of_lt hdenom)
  calc
    c * ((1 - r ^ N) / (1 - r))
        ≤ c * (1 / (1 - r)) := mul_le_mul_of_nonneg_left hfrac hc
    _ = c / (1 - r) := by ring

/-- Adaptação contratante por tarefa: a cada passo `t`, o arrependimento em cada tarefa
    contrai por um fator `ρ ∈ [0, 1)`. -/
def ContractiveMetaAdaptation {K : ℕ} (M : MetaTaskModel K) (ρ : ℝ) : Prop :=
  0 ≤ ρ ∧ ρ < 1 ∧
  ∀ i : Fin K, ∀ t : ℕ, task_regret M i (t + 1) ≤ ρ * task_regret M i t

/-- Decaimento geométrico do arrependimento por tarefa sob adaptação contratante. -/
theorem task_regret_geometric_decay {K : ℕ} (M : MetaTaskModel K) (ρ : ℝ)
    (hcont : ContractiveMetaAdaptation M ρ) (i : Fin K) (t : ℕ) :
    task_regret M i t ≤ ρ ^ t * task_regret M i 0 := by
  induction t with
  | zero => simp
  | succ k ih =>
    calc
      task_regret M i (k + 1)
          ≤ ρ * task_regret M i k := hcont.2.2 i k
      _ ≤ ρ * (ρ ^ k * task_regret M i 0) :=
          mul_le_mul_of_nonneg_left ih hcont.1
      _ = ρ ^ (k + 1) * task_regret M i 0 := by
          rw [pow_succ']
          ring

/-- Decaimento geométrico do arrependimento esperado sob qualquer distribuição finita `D`. -/
theorem expected_regret_step_decay {K : ℕ} (D : TaskDistribution K)
    (M : MetaTaskModel K) (ρ : ℝ)
    (hcont : ContractiveMetaAdaptation M ρ) (t : ℕ) :
    expected_regret D M t ≤ expected_regret D M 0 * ρ ^ t := by
  unfold expected_regret
  calc
    ∑ i : Fin K, D.prob i * task_regret M i t
        ≤ ∑ i : Fin K, D.prob i * (ρ ^ t * task_regret M i 0) := by
          apply Finset.sum_le_sum
          intro i _
          exact mul_le_mul_of_nonneg_left (task_regret_geometric_decay M ρ hcont i t) (D.prob_nonneg i)
    _ = (∑ i : Fin K, D.prob i * task_regret M i 0) * ρ ^ t := by
          rw [Finset.sum_mul]
          apply Finset.sum_congr rfl
          intro i _
          ring

/-- Cota fechada de arrependimento esperado acumulado em horizonte finito `N`
    sob uma distribuição de tarefas `D` e adaptação contratante de taxa `ρ`. -/
theorem cumulative_expected_regret_bounded {K : ℕ} (D : TaskDistribution K)
    (M : MetaTaskModel K) (ρ Δ₀ : ℝ)
    (hcont : ContractiveMetaAdaptation M ρ)
    (hinit : ∀ i : Fin K, task_regret M i 0 ≤ Δ₀)
    (hΔ : 0 ≤ Δ₀) (N : ℕ) :
    cumulative_expected_regret D M N ≤ Δ₀ / (1 - ρ) := by
  have hexp0 : expected_regret D M 0 ≤ Δ₀ := by
    unfold expected_regret
    calc
      ∑ i : Fin K, D.prob i * task_regret M i 0
          ≤ ∑ i : Fin K, D.prob i * Δ₀ := by
            apply Finset.sum_le_sum
            intro i _
            exact mul_le_mul_of_nonneg_left (hinit i) (D.prob_nonneg i)
      _ = Δ₀ := by
            rw [← Finset.sum_mul, D.prob_sum_one, one_mul]
  unfold cumulative_expected_regret
  calc
    ∑ t ∈ Finset.range N, expected_regret D M t
        ≤ ∑ t ∈ Finset.range N, Δ₀ * ρ ^ t := by
          apply Finset.sum_le_sum
          intro t _
          have hdec := expected_regret_step_decay D M ρ hcont t
          have hpow : 0 ≤ ρ ^ t := pow_nonneg hcont.1 t
          have hmul : expected_regret D M 0 * ρ ^ t ≤ Δ₀ * ρ ^ t :=
            mul_le_mul_of_nonneg_right hexp0 hpow
          exact le_trans hdec hmul
    _ ≤ Δ₀ / (1 - ρ) := meta_geom_series_le Δ₀ ρ hΔ hcont.1 hcont.2.1 N

/-- Cota de transferência instantânea sob mudança de distribuição de tarefas (`D_src → D_tgt`):
    a diferença de arrependimento esperado é controlada pelo limite uniforme por tarefa `B`
    multiplicado pela distância L1 entre as distribuições. -/
theorem task_shift_instant_regret_bound {K : ℕ}
    (D_src D_tgt : TaskDistribution K) (M : MetaTaskModel K) (t : ℕ) (B : ℝ)
    (hB : ∀ i : Fin K, |task_regret M i t| ≤ B) :
    |expected_regret D_tgt M t - expected_regret D_src M t| ≤
      B * task_dist_l1 D_src D_tgt := by
  unfold expected_regret task_dist_l1
  rw [← Finset.sum_sub_distrib]
  have hrew :
      ∑ i : Fin K, (D_tgt.prob i * task_regret M i t - D_src.prob i * task_regret M i t) =
        ∑ i : Fin K, (D_tgt.prob i - D_src.prob i) * task_regret M i t := by
    apply Finset.sum_congr rfl
    intro i _
    ring
  rw [hrew]
  calc
    |∑ i : Fin K, (D_tgt.prob i - D_src.prob i) * task_regret M i t|
        ≤ ∑ i : Fin K, |(D_tgt.prob i - D_src.prob i) * task_regret M i t| :=
          Finset.abs_sum_le_sum_abs _ _
    _ = ∑ i : Fin K, |D_src.prob i - D_tgt.prob i| * |task_regret M i t| := by
          apply Finset.sum_congr rfl
          intro i _
          rw [abs_mul, abs_sub_comm]
    _ ≤ ∑ i : Fin K, |D_src.prob i - D_tgt.prob i| * B := by
          apply Finset.sum_le_sum
          intro i _
          exact mul_le_mul_of_nonneg_left (hB i) (abs_nonneg _)
    _ = B * ∑ i : Fin K, |D_src.prob i - D_tgt.prob i| := by
          rw [← Finset.sum_mul, mul_comm]

/-- Cota de transferência acumulada sob mudança de distribuição (`D_src → D_tgt`)
    em horizonte finito `N`: o arrependimento acumulado na distribuição alvo é limitado
    pelo arrependimento na fonte mais uma penalidade proporcional à distância L1
    `task_dist_l1 D_src D_tgt`. -/
theorem task_shift_cumulative_regret_bounded {K : ℕ}
    (D_src D_tgt : TaskDistribution K) (M : MetaTaskModel K) (ρ Δ₀ : ℝ)
    (hcont : ContractiveMetaAdaptation M ρ)
    (hnonneg : ∀ i : Fin K, ∀ t : ℕ, 0 ≤ task_regret M i t)
    (hinit : ∀ i : Fin K, task_regret M i 0 ≤ Δ₀)
    (hΔ : 0 ≤ Δ₀) (N : ℕ) :
    cumulative_expected_regret D_tgt M N ≤
      cumulative_expected_regret D_src M N +
        (Δ₀ * task_dist_l1 D_src D_tgt) / (1 - ρ) := by
  have hstep : ∀ t : ℕ,
      expected_regret D_tgt M t ≤
        expected_regret D_src M t + (Δ₀ * task_dist_l1 D_src D_tgt) * ρ ^ t := by
    intro t
    have hB : ∀ i : Fin K, |task_regret M i t| ≤ Δ₀ * ρ ^ t := by
      intro i
      rw [abs_of_nonneg (hnonneg i t)]
      have hdec := task_regret_geometric_decay M ρ hcont i t
      have hpow : 0 ≤ ρ ^ t := pow_nonneg hcont.1 t
      have hmul : ρ ^ t * task_regret M i 0 ≤ ρ ^ t * Δ₀ :=
        mul_le_mul_of_nonneg_left (hinit i) hpow
      linarith
    have hdiff := task_shift_instant_regret_bound D_src D_tgt M t (Δ₀ * ρ ^ t) hB
    have hle := (abs_le.mp hdiff).2
    linarith
  unfold cumulative_expected_regret
  calc
    ∑ t ∈ Finset.range N, expected_regret D_tgt M t
        ≤ ∑ t ∈ Finset.range N,
            (expected_regret D_src M t + (Δ₀ * task_dist_l1 D_src D_tgt) * ρ ^ t) := by
          apply Finset.sum_le_sum
          intro t _
          exact hstep t
    _ = (∑ t ∈ Finset.range N, expected_regret D_src M t) +
          (∑ t ∈ Finset.range N, (Δ₀ * task_dist_l1 D_src D_tgt) * ρ ^ t) :=
          Finset.sum_add_distrib
    _ ≤ (∑ t ∈ Finset.range N, expected_regret D_src M t) +
          (Δ₀ * task_dist_l1 D_src D_tgt) / (1 - ρ) := by
          have hc : 0 ≤ Δ₀ * task_dist_l1 D_src D_tgt :=
            mul_nonneg hΔ (task_dist_l1_nonneg D_src D_tgt)
          linarith [meta_geom_series_le (Δ₀ * task_dist_l1 D_src D_tgt) ρ hc hcont.1 hcont.2.1 N]

/-- Arrependimento acumulado sob uma agenda dinâmica de mudanças de tarefas `sched : ℕ → TaskDistribution K`. -/
def dynamic_shift_cumulative_regret {K : ℕ}
    (sched : ℕ → TaskDistribution K) (M : MetaTaskModel K) (N : ℕ) : ℝ :=
  ∑ t ∈ Finset.range N, expected_regret (sched t) M t

/-- Cota uniforme de arrependimento acumulado sob qualquer sequência finita de mudanças
    de distribuição de tarefas `sched : ℕ → TaskDistribution K`: mesmo com mudança de
    tarefa a cada passo, a adaptação contratante por tarefa limita o arrependimento
    acumulado em `Δ₀ / (1 - ρ)`. -/
theorem task_shift_schedule_regret_bounded {K : ℕ}
    (sched : ℕ → TaskDistribution K) (M : MetaTaskModel K) (ρ Δ₀ : ℝ)
    (hcont : ContractiveMetaAdaptation M ρ)
    (hinit : ∀ i : Fin K, task_regret M i 0 ≤ Δ₀)
    (hΔ : 0 ≤ Δ₀) (N : ℕ) :
    dynamic_shift_cumulative_regret sched M N ≤ Δ₀ / (1 - ρ) := by
  unfold dynamic_shift_cumulative_regret
  calc
    ∑ t ∈ Finset.range N, expected_regret (sched t) M t
        ≤ ∑ t ∈ Finset.range N, Δ₀ * ρ ^ t := by
          apply Finset.sum_le_sum
          intro t _
          have hdec := expected_regret_step_decay (sched t) M ρ hcont t
          have hexp0 : expected_regret (sched t) M 0 ≤ Δ₀ := by
            unfold expected_regret
            calc
              ∑ i : Fin K, (sched t).prob i * task_regret M i 0
                  ≤ ∑ i : Fin K, (sched t).prob i * Δ₀ := by
                    apply Finset.sum_le_sum
                    intro i _
                    exact mul_le_mul_of_nonneg_left (hinit i) ((sched t).prob_nonneg i)
              _ = Δ₀ := by
                    rw [← Finset.sum_mul, (sched t).prob_sum_one, one_mul]
          have hpow : 0 ≤ ρ ^ t := pow_nonneg hcont.1 t
          exact le_trans hdec (mul_le_mul_of_nonneg_right hexp0 hpow)
    _ ≤ Δ₀ / (1 - ρ) := meta_geom_series_le Δ₀ ρ hΔ hcont.1 hcont.2.1 N

end AGI
