/-
  AGI/CausalCalculus.lean
  SPDX-License-Identifier: MIT
  Selo: ARKHE-AGI-v3.1-2026-12-13

  Cálculo causal em horizonte finito (`do`-operador sobre transições estruturais
  de estado): define trajetórias observacionais vs. contrafactuais sob agendas
  de intervenções e prova cotas de divergência contrafactual (geométrica,
  não-expansiva e contratante).
-/
import Mathlib.Data.Real.Basic
import Mathlib.Algebra.BigOperators.Group.Finset.Basic
import Mathlib.Algebra.BigOperators.Ring.Finset
import Mathlib.Algebra.Order.BigOperators.Group.Finset
import Mathlib.Tactic.Linarith
import Mathlib.Tactic.Ring
import AGI.MetaLearning

open scoped BigOperators

namespace AGI

/-- Passo estrutural sob intervenção causal (`do`-operador): executa o mecanismo
    estrutural `f` e aplica a intervenção `iv` sobre o estado resultante. -/
def do_step {S : Type*} (f : S → S) (iv : S → S) (s : S) : S :=
  iv (f s)

/-- Trajetória contrafactual sob uma agenda de intervenções causais `sched : ℕ → (S → S)`. -/
def do_trajectory {S : Type*} (f : S → S) (sched : ℕ → (S → S)) (s₀ : S) : ℕ → S
  | 0 => s₀
  | n + 1 => do_step f (sched n) (do_trajectory f sched s₀ n)

/-- Trajetória observacional (sem intervenções): caso particular `sched = fun _ => id`. -/
def obs_trajectory {S : Type*} (f : S → S) (s₀ : S) : ℕ → S :=
  do_trajectory f (fun _ => id) s₀

/-- Distância pseudométrica abstrata com identidade reflexiva e desigualdade triangular. -/
structure PseudoMetric (S : Type*) where
  dist : S → S → ℝ
  self_zero : ∀ s, dist s s = 0
  triangle : ∀ a b c, dist a c ≤ dist a b + dist b c

/-- Mecanismo estrutural `L`-Lipschitz em relação a uma pseudométrica `pm`. -/
def StructuralLipschitz {S : Type*} (pm : PseudoMetric S) (f : S → S) (L : ℝ) : Prop :=
  0 ≤ L ∧ ∀ s₁ s₂, pm.dist (f s₁) (f s₂) ≤ L * pm.dist s₁ s₂

/-- Intervenção causal limitada por raio `δ` na pseudométrica `pm`. -/
def BoundedIntervention {S : Type*} (pm : PseudoMetric S) (iv : S → S) (δ : ℝ) : Prop :=
  ∀ s, pm.dist s (iv s) ≤ δ

private lemma sum_range_succ_geom (L : ℝ) (k : ℕ) :
    ∑ t ∈ Finset.range (k + 1), L ^ t = 1 + L * ∑ t ∈ Finset.range k, L ^ t := by
  induction k with
  | zero => simp
  | succ m ihm =>
    rw [Finset.sum_range_succ]
    conv_lhs => rw [ihm]
    rw [Finset.sum_range_succ, pow_succ']
    ring

/-- Cota geral de divergência contrafactual em horizonte finito `n`:
    se o mecanismo estrutural `f` é `L`-Lipschitz e cada intervenção `sched t`
    desloca o estado em no máximo `δ`, então a divergência contrafactual no passo `n`
    satisfaz `dist (obs n) (do n) ≤ δ * ∑ t < n, L ^ t`. -/
theorem counterfactual_divergence_bounded {S : Type*}
    (pm : PseudoMetric S) (f : S → S) (sched : ℕ → (S → S)) (s₀ : S)
    (L δ : ℝ)
    (hLip : StructuralLipschitz pm f L)
    (hsched : ∀ t, BoundedIntervention pm (sched t) δ)
    (n : ℕ) :
    pm.dist (obs_trajectory f s₀ n) (do_trajectory f sched s₀ n) ≤
      δ * ∑ t ∈ Finset.range n, L ^ t := by
  induction n with
  | zero =>
    simp [obs_trajectory, do_trajectory, pm.self_zero]
  | succ k ih =>
    simp only [obs_trajectory, do_trajectory, do_step, id_eq]
    have htri := pm.triangle
      (f (do_trajectory f (fun _ => id) s₀ k))
      (f (do_trajectory f sched s₀ k))
      (sched k (f (do_trajectory f sched s₀ k)))
    have hstep_lip :
        pm.dist (f (do_trajectory f (fun _ => id) s₀ k)) (f (do_trajectory f sched s₀ k)) ≤
          L * pm.dist (do_trajectory f (fun _ => id) s₀ k) (do_trajectory f sched s₀ k) :=
      hLip.2 _ _
    have hiv :
        pm.dist (f (do_trajectory f sched s₀ k)) (sched k (f (do_trajectory f sched s₀ k))) ≤ δ :=
      hsched k _
    have hmul :
        L * pm.dist (do_trajectory f (fun _ => id) s₀ k) (do_trajectory f sched s₀ k) ≤
          L * (δ * ∑ t ∈ Finset.range k, L ^ t) :=
      mul_le_mul_of_nonneg_left ih hLip.1
    have hsum_step :
        L * (δ * ∑ t ∈ Finset.range k, L ^ t) + δ =
          δ * ∑ t ∈ Finset.range (k + 1), L ^ t := by
      rw [sum_range_succ_geom]
      ring
    linarith

/-- Cota linear de divergência contrafactual para transições não-expansivas (`L ≤ 1`):
    em `n` passos, a divergência é no máximo `n * δ`. -/
theorem counterfactual_divergence_nonexpansive {S : Type*}
    (pm : PseudoMetric S) (f : S → S) (sched : ℕ → (S → S)) (s₀ : S)
    (L δ : ℝ)
    (hLip : StructuralLipschitz pm f L)
    (hL1 : L ≤ 1)
    (hδ : 0 ≤ δ)
    (hsched : ∀ t, BoundedIntervention pm (sched t) δ)
    (n : ℕ) :
    pm.dist (obs_trajectory f s₀ n) (do_trajectory f sched s₀ n) ≤ (n : ℝ) * δ := by
  have hgen := counterfactual_divergence_bounded pm f sched s₀ L δ hLip hsched n
  have hsum_le : (∑ t ∈ Finset.range n, L ^ t) ≤ (n : ℝ) := by
    calc
      ∑ t ∈ Finset.range n, L ^ t
          ≤ ∑ _t ∈ Finset.range n, (1 : ℝ) := by
            apply Finset.sum_le_sum
            intro t _
            exact pow_le_one₀ hLip.1 hL1
      _ = (n : ℝ) := by simp
  have hmul : δ * (∑ t ∈ Finset.range n, L ^ t) ≤ δ * (n : ℝ) :=
    mul_le_mul_of_nonneg_left hsum_le hδ
  linarith

/-- Cota uniforme de divergência contrafactual para transições estritamente contratantes
    (`L < 1`): para qualquer horizonte `n : ℕ`, a divergência permanece limitada por
    `δ / (1 - L)`. -/
theorem counterfactual_divergence_contractive {S : Type*}
    (pm : PseudoMetric S) (f : S → S) (sched : ℕ → (S → S)) (s₀ : S)
    (L δ : ℝ)
    (hLip : StructuralLipschitz pm f L)
    (hL1 : L < 1)
    (hδ : 0 ≤ δ)
    (hsched : ∀ t, BoundedIntervention pm (sched t) δ)
    (n : ℕ) :
    pm.dist (obs_trajectory f s₀ n) (do_trajectory f sched s₀ n) ≤ δ / (1 - L) := by
  have hgen := counterfactual_divergence_bounded pm f sched s₀ L δ hLip hsched n
  have hgeom : δ * (∑ t ∈ Finset.range n, L ^ t) ≤ δ / (1 - L) := by
    rw [Finset.mul_sum]
    exact meta_geom_series_le δ L hδ hLip.1 hL1 n
  exact le_trans hgen hgeom

end AGI
