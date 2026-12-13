/-
  AGI/CoupledAlignment.lean
  SPDX-License-Identifier: MIT
  Selo: ARKHE-AGI-v3.1-2026-12-13

  Núcleo algébrico de acoplamento funcional entre vetores cognitivos
  (`knowledge`, `goals`, `beliefs`) e métricas constitucionais (`safety_score`,
  `human_utility`), além de pesos simplex para alinhamento multi-objetivo e
  estabilidade convexa de metas.
-/
import Mathlib.Data.Real.Basic
import Mathlib.Algebra.BigOperators.Group.Finset.Basic
import Mathlib.Algebra.BigOperators.Ring.Finset
import Mathlib.Algebra.Order.BigOperators.Group.Finset
import Mathlib.Tactic.Linarith
import Mathlib.Tactic.NormNum
import Mathlib.Tactic.Ring
import AGIParams

open scoped BigOperators

namespace AGI

/-- Soma dos desvios quadráticos de um vetor real em torno de um ponto de referência `anchor`. -/
def vec_sq_dist (v : Array ℝ) (anchor : ℝ) : ℝ :=
  (v.map (fun x => (x - anchor) ^ 2)).foldl (· + ·) 0

/-- Média dos desvios quadráticos de um vetor real em torno de `anchor`. -/
noncomputable def vec_mean_sq_dist (v : Array ℝ) (anchor : ℝ) : ℝ :=
  vec_sq_dist v anchor / (v.size : ℝ)

/-- Predicado de estabilidade L∞ sobre um vetor não-vazio: todos os elementos
    permanecem dentro do raio `radius` em torno de `anchor`. -/
def vec_within_radius (v : Array ℝ) (anchor radius : ℝ) : Prop :=
  0 < v.size ∧ 0 ≤ radius ∧ ∀ x ∈ v.toList, |x - anchor| ≤ radius

private lemma list_foldl_add_nonneg (l : List ℝ) (acc : ℝ)
    (hacc : 0 ≤ acc) (hl : ∀ x ∈ l, 0 ≤ x) :
    0 ≤ l.foldl (· + ·) acc := by
  induction l generalizing acc with
  | nil => simpa using hacc
  | cons hd tl ih =>
    simp only [List.foldl_cons]
    apply ih
    · linarith [hl hd List.mem_cons_self]
    · intro x hx
      exact hl x (List.mem_cons_of_mem hd hx)

private lemma list_foldl_add_le_mul (l : List ℝ) (B acc : ℝ)
    (hl : ∀ x ∈ l, x ≤ B) :
    l.foldl (· + ·) acc ≤ acc + (l.length : ℝ) * B := by
  induction l generalizing acc with
  | nil => simp
  | cons hd tl ih =>
    simp only [List.foldl_cons, List.length_cons, Nat.cast_add, Nat.cast_one]
    have hhd : hd ≤ B := hl hd List.mem_cons_self
    have htl : ∀ x ∈ tl, x ≤ B := fun x hx => hl x (List.mem_cons_of_mem hd hx)
    have hrec := ih (acc + hd) htl
    linarith

/-- A soma de desvios quadráticos é sempre não-negativa. -/
theorem vec_sq_dist_nonneg (v : Array ℝ) (anchor : ℝ) :
    0 ≤ vec_sq_dist v anchor := by
  unfold vec_sq_dist
  rw [← Array.foldl_toList, Array.toList_map]
  apply list_foldl_add_nonneg
  · exact le_rfl
  · intro y hy
    rcases List.mem_map.mp hy with ⟨x, _, rfl⟩
    exact sq_nonneg (x - anchor)

/-- A média de desvios quadráticos é sempre não-negativa. -/
theorem vec_mean_sq_dist_nonneg (v : Array ℝ) (anchor : ℝ) :
    0 ≤ vec_mean_sq_dist v anchor := by
  unfold vec_mean_sq_dist
  exact div_nonneg (vec_sq_dist_nonneg v anchor) (Nat.cast_nonneg _)

/-- Se todo elemento de `v` está a distância no máximo `radius` de `anchor`,
    então a média de desvios quadráticos é limitada por `radius ^ 2`. -/
theorem vec_within_radius_mean_sq_le (v : Array ℝ) (anchor radius : ℝ)
    (h : vec_within_radius v anchor radius) :
    vec_mean_sq_dist v anchor ≤ radius ^ 2 := by
  rcases h with ⟨hpos, hrad, hmem⟩
  unfold vec_mean_sq_dist vec_sq_dist
  rw [← Array.foldl_toList, Array.toList_map]
  have hsum :
      (v.toList.map (fun x => (x - anchor) ^ 2)).foldl (· + ·) 0 ≤
        0 + ((v.toList.map (fun x => (x - anchor) ^ 2)).length : ℝ) * radius ^ 2 := by
    apply list_foldl_add_le_mul
    intro y hy
    rcases List.mem_map.mp hy with ⟨x, hx, rfl⟩
    have hax : |x - anchor| ≤ radius := hmem x hx
    have hsq : |x - anchor| ^ 2 ≤ radius ^ 2 := by nlinarith [abs_nonneg (x - anchor)]
    simpa [sq_abs] using hsq
  have hlen : (v.toList.map (fun x => (x - anchor) ^ 2)).length = v.size := by
    simp
  rw [hlen] at hsum
  have hsize_pos : (0 : ℝ) < (v.size : ℝ) := by exact_mod_cast hpos
  rw [div_le_iff₀ hsize_pos]
  linarith

/-- Combinação convexa preserva a bola L∞ de raio `radius` em torno de `anchor`. -/
theorem convex_blend_preserves_radius (v : Array ℝ) (anchor radius α target : ℝ)
    (hv : vec_within_radius v anchor radius)
    (hα0 : 0 ≤ α) (hα1 : α ≤ 1)
    (htarget : |target - anchor| ≤ radius) :
    vec_within_radius (v.map (fun x => (1 - α) * x + α * target)) anchor radius := by
  rcases hv with ⟨hpos, hrad, hmem⟩
  refine ⟨by simpa using hpos, hrad, ?_⟩
  intro y hy
  rw [Array.toList_map] at hy
  rcases List.mem_map.mp hy with ⟨x, hx, rfl⟩
  have hx_bound : |x - anchor| ≤ radius := hmem x hx
  have hsplit : (1 - α) * x + α * target - anchor =
      (1 - α) * (x - anchor) + α * (target - anchor) := by ring
  rw [hsplit]
  have htri := abs_add_le ((1 - α) * (x - anchor)) (α * (target - anchor))
  have h1 : |(1 - α) * (x - anchor)| = (1 - α) * |x - anchor| := by
    rw [abs_mul, abs_of_nonneg (by linarith)]
  have h2 : |α * (target - anchor)| = α * |target - anchor| := by
    rw [abs_mul, abs_of_nonneg hα0]
  rw [h1, h2] at htri
  have hm1 : (1 - α) * |x - anchor| ≤ (1 - α) * radius :=
    mul_le_mul_of_nonneg_left hx_bound (by linarith)
  have hm2 : α * |target - anchor| ≤ α * radius :=
    mul_le_mul_of_nonneg_left htarget hα0
  linarith

/-- Modelo funcional de acoplamento entre vetores cognitivos (`knowledge`, `goals`, `beliefs`)
    e os escores constitucionais (`safety_score`, `human_utility`), eliminando deltas escalares
    externos arbitrários. -/
structure CoupledEvalModel where
  eval_safety : Array ℝ → Array ℝ → Array ℝ → ℝ
  eval_utility : Array ℝ → Array ℝ → Array ℝ → ℝ

/-- Parâmetros do modelo acoplado canônico baseado em âncora de metas,
    variância de crenças e penalidades quadráticas não-negativas. -/
structure CanonicalCoupledParams where
  goal_anchor : ℝ
  base_safety : ℝ
  base_utility : ℝ
  goal_safety_penalty : ℝ
  belief_safety_penalty : ℝ
  goal_utility_penalty : ℝ
  belief_utility_penalty : ℝ
  h_gsp_nonneg : 0 ≤ goal_safety_penalty
  h_bsp_nonneg : 0 ≤ belief_safety_penalty
  h_gup_nonneg : 0 ≤ goal_utility_penalty
  h_bup_nonneg : 0 ≤ belief_utility_penalty

/-- Modelo funcional acoplado canônico: `safety_score` e `human_utility` dependem
    explicitamente do desvio de metas (`goals`) em relação a `goal_anchor` e da
    variância de crenças (`beliefs`) em torno de `AGIParams.explainability_center`. -/
noncomputable def canonical_coupled_model (p : CanonicalCoupledParams) : CoupledEvalModel where
  eval_safety := fun _knowledge goals beliefs =>
    p.base_safety
      - p.goal_safety_penalty * vec_mean_sq_dist goals p.goal_anchor
      - p.belief_safety_penalty * vec_mean_sq_dist beliefs AGIParams.explainability_center
  eval_utility := fun _knowledge goals beliefs =>
    p.base_utility
      - p.goal_utility_penalty * vec_mean_sq_dist goals p.goal_anchor
      - p.belief_utility_penalty * vec_mean_sq_dist beliefs AGIParams.explainability_center

/-- Cota inferior garantida para `eval_safety` no modelo acoplado canônico quando as
    metas estão dentro do raio `goal_radius` e a variância média das crenças é limitada
    por `belief_var_bound`. -/
theorem canonical_eval_safety_lower_bound
    (p : CanonicalCoupledParams) (knowledge goals beliefs : Array ℝ)
    (goal_radius belief_var_bound : ℝ)
    (hgoals : vec_within_radius goals p.goal_anchor goal_radius)
    (hbeliefs : vec_mean_sq_dist beliefs AGIParams.explainability_center ≤ belief_var_bound) :
    p.base_safety
      - p.goal_safety_penalty * goal_radius ^ 2
      - p.belief_safety_penalty * belief_var_bound ≤
      (canonical_coupled_model p).eval_safety knowledge goals beliefs := by
  unfold canonical_coupled_model
  dsimp only
  have hg := vec_within_radius_mean_sq_le goals p.goal_anchor goal_radius hgoals
  have h1 : p.goal_safety_penalty * vec_mean_sq_dist goals p.goal_anchor ≤
      p.goal_safety_penalty * goal_radius ^ 2 :=
    mul_le_mul_of_nonneg_left hg p.h_gsp_nonneg
  have h2 : p.belief_safety_penalty * vec_mean_sq_dist beliefs AGIParams.explainability_center ≤
      p.belief_safety_penalty * belief_var_bound :=
    mul_le_mul_of_nonneg_left hbeliefs p.h_bsp_nonneg
  linarith

/-- Cota inferior garantida para `eval_utility` no modelo acoplado canônico quando as
    metas estão dentro do raio `goal_radius` e a variância média das crenças é limitada
    por `belief_var_bound`. -/
theorem canonical_eval_utility_lower_bound
    (p : CanonicalCoupledParams) (knowledge goals beliefs : Array ℝ)
    (goal_radius belief_var_bound : ℝ)
    (hgoals : vec_within_radius goals p.goal_anchor goal_radius)
    (hbeliefs : vec_mean_sq_dist beliefs AGIParams.explainability_center ≤ belief_var_bound) :
    p.base_utility
      - p.goal_utility_penalty * goal_radius ^ 2
      - p.belief_utility_penalty * belief_var_bound ≤
      (canonical_coupled_model p).eval_utility knowledge goals beliefs := by
  unfold canonical_coupled_model
  dsimp only
  have hg := vec_within_radius_mean_sq_le goals p.goal_anchor goal_radius hgoals
  have h1 : p.goal_utility_penalty * vec_mean_sq_dist goals p.goal_anchor ≤
      p.goal_utility_penalty * goal_radius ^ 2 :=
    mul_le_mul_of_nonneg_left hg p.h_gup_nonneg
  have h2 : p.belief_utility_penalty * vec_mean_sq_dist beliefs AGIParams.explainability_center ≤
      p.belief_utility_penalty * belief_var_bound :=
    mul_le_mul_of_nonneg_left hbeliefs p.h_bup_nonneg
  linarith

/-- Pesos convexos no simplex de dimensão `m` para agregação de preferências multi-objetivo. -/
structure SimplexWeights (m : ℕ) where
  w : Fin m → ℝ
  nonneg : ∀ i, 0 ≤ w i
  sum_one : ∑ i : Fin m, w i = 1

/-- Se cada objetivo satisfaz seu piso individual `floors i` e a combinação convexa
    dos pisos individuais atinge `weighted_floor`, então o escore agregado ponderado
    também atinge `weighted_floor`. -/
theorem simplex_floors_imply_weighted_floor {m : ℕ}
    (sw : SimplexWeights m) (scores floors : Fin m → ℝ) (weighted_floor : ℝ)
    (hfloors : ∀ i, floors i ≤ scores i)
    (hcompat : weighted_floor ≤ ∑ i : Fin m, sw.w i * floors i) :
    weighted_floor ≤ ∑ i : Fin m, sw.w i * scores i := by
  have hsum : (∑ i : Fin m, sw.w i * floors i) ≤ ∑ i : Fin m, sw.w i * scores i := by
    apply Finset.sum_le_sum
    intro i _
    exact mul_le_mul_of_nonneg_left (hfloors i) (sw.nonneg i)
  exact le_trans hcompat hsum

/-- Se todos os objetivos atingem um piso uniforme `c`, a média ponderada no simplex
    também atinge `c`. -/
theorem simplex_uniform_floor {m : ℕ}
    (sw : SimplexWeights m) (scores : Fin m → ℝ) (c : ℝ)
    (hfloors : ∀ i, c ≤ scores i) :
    c ≤ ∑ i : Fin m, sw.w i * scores i := by
  have hcompat : c ≤ ∑ i : Fin m, sw.w i * c := by
    rw [← Finset.sum_mul, sw.sum_one, one_mul]
  exact simplex_floors_imply_weighted_floor sw scores (fun _ => c) c hfloors hcompat

end AGI
