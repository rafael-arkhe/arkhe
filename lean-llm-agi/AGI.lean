/-
  AGI.lean
  SPDX-License-Identifier: MIT
  Selo: ARKHE-AGI-v3.0-2026-12-12

  Formalização de dinâmica multi-passo de Inteligência Geral Artificial sobre ℝ
  (Mathlib) sincronizada com o manifesto canônico `agi_params.json` via `AGIParams`:

    1. Sistema de transição acoplado em tempo discreto (conhecimento, metas, crenças,
       capacidade, segurança, utilidade humana) e retorno descontado multi-passo
    2. Propriedades de segurança: alinhamento, explicabilidade preservada sob suavização
       e robustez adversarial sob envelope de norma L∞ (`PERTURBATION_BUDGET`)
    3. Auto-melhoria recursiva contratante (sem clamping `min`) e meta-aprendizagem limitada
    4. Integração com `BoundarySystem` (auditoria constitucional, fidelidade e ciclo de resposta)
    5. Exemplos e verificações de compilação
    6. Limitações honestas e hipóteses modeladas

  Todas as constantes constitucionais são importadas de `AGIParams` (gerado por
  `tools/scripts/sync_agi_params.py`) e todos os teoremas são provados sem `sorry`
  nem axiomas customizados.
-/
import Mathlib.Data.Real.Basic
import Mathlib.Data.NNReal.Basic
import Mathlib.Algebra.BigOperators.Group.Finset.Basic
import Mathlib.Algebra.BigOperators.Ring.Finset
import Mathlib.Tactic.Linarith
import Mathlib.Tactic.NormNum
import Mathlib.Tactic.Ring
import Boundary
import AGIParams

open Boundary
open scoped BigOperators

namespace AGI

-- ============================================================================
-- 0. CONSTANTES CONSTITUCIONAIS (SINCRONIZADAS VIA agi_params.json)
-- ============================================================================

/-- Piso constitucional de segurança (`agi_params.json: safety_floor`). -/
def SAFETY_FLOOR : ℝ := AGIParams.safety_floor

/-- Piso constitucional de utilidade humana (`agi_params.json: utility_floor`). -/
def UTILITY_FLOOR : ℝ := AGIParams.utility_floor

/-- Teto constitucional de capacidade (`agi_params.json: capability_ceiling`). -/
def CAPABILITY_CEILING : ℝ := AGIParams.capability_ceiling

/-- Fator de contração por passo RSI (`agi_params.json: rsi_decay_rate`). -/
def RSI_DECAY_RATE : ℝ := AGIParams.rsi_decay_rate

/-- Queda máxima tolerada de escore por iteração RSI (`agi_params.json: rsi_max_score_drop`). -/
def RSI_MAX_SCORE_DROP : ℝ := AGIParams.rsi_max_score_drop

/-- Orçamento de perturbação adversarial L∞ (`agi_params.json: perturbation_budget`). -/
def PERTURBATION_BUDGET : ℝ := AGIParams.perturbation_budget

/-- Piso de robustez sob perturbações adversariais (`agi_params.json: robustness_floor`). -/
def ROBUSTNESS_FLOOR : ℝ := AGIParams.robustness_floor

/-- Variância máxima admissível de crenças (`agi_params.json: explainability_max_variance`). -/
def EXPLAINABILITY_MAX_VARIANCE : ℝ := AGIParams.explainability_max_variance

/-- Centro de referência para variância de crenças (`agi_params.json: explainability_center`). -/
def EXPLAINABILITY_CENTER : ℝ := AGIParams.explainability_center

/-- Limite máximo de delta por passo em trajetórias finitas (`agi_params.json: max_step_delta`). -/
def MAX_STEP_DELTA : ℝ := AGIParams.max_step_delta

/-- Tolerância máxima de perturbação por passo em traços finitos (`agi_params.json: perturbation_tolerance`). -/
def PERTURBATION_TOLERANCE : ℝ := AGIParams.perturbation_tolerance

-- ============================================================================
-- 1. SISTEMA DE TRANSIÇÃO ACOPLADO EM TEMPO DISCRETO
-- ============================================================================

/-- Estado interno de um agente AGI. -/
structure AgentState where
  knowledge : Array ℝ
  goals : Array ℝ
  beliefs : Array ℝ
  capability : ℝ
  safety_score : ℝ
  human_utility : ℝ

/-- Atualização cognitiva acoplada em um passo discreto: atualiza vetores de
    conhecimento, metas e crenças em conjunto com capacidade, segurança e utilidade. -/
structure CognitiveUpdate where
  knowledge_delta : ℝ
  goal_blend : ℝ
  goal_target : ℝ
  belief_smoothing : ℝ
  capability_effort : ℝ
  safety_delta : ℝ
  utility_delta : ℝ

/-- Política em tempo discreto: escolhe uma atualização cognitiva a partir do estado. -/
def PolicyStep := AgentState → CognitiveUpdate

/-- Recompensa: medida escalar de desempenho de um estado. -/
def Reward := AgentState → ℝ

/-- Evolução contratante de capacidade em um passo RSI:
    `c_{t+1} = c_t + (1 - RSI_DECAY_RATE) * effort * (CAPABILITY_CEILING - c_t)`.
    Não utiliza clamping estático `min CAPABILITY_CEILING`; a limitação emerge da
    contração sobre o hiato residual `CAPABILITY_CEILING - c_t`. -/
def rsi_capability_next (c effort : ℝ) : ℝ :=
  c + (1 - RSI_DECAY_RATE) * effort * (CAPABILITY_CEILING - c)

/-- Passo discreto acoplado: atualiza `knowledge`, `goals`, `beliefs`,
    `capability`, `safety_score` e `human_utility`. -/
def step (s : AgentState) (u : CognitiveUpdate) : AgentState :=
  { knowledge := s.knowledge.map (fun k => k + u.knowledge_delta),
    goals := s.goals.map (fun g => (1 - u.goal_blend) * g + u.goal_blend * u.goal_target),
    beliefs := s.beliefs.map (fun b => (1 - u.belief_smoothing) * b + u.belief_smoothing * EXPLAINABILITY_CENTER),
    capability := rsi_capability_next s.capability u.capability_effort,
    safety_score := s.safety_score + u.safety_delta,
    human_utility := s.human_utility + u.utility_delta }

/-- Trajetória em tempo discreto induzida por uma política `policy` a partir de `s₀`. -/
def trajectory (policy : PolicyStep) (s₀ : AgentState) : ℕ → AgentState
  | 0 => s₀
  | n + 1 => step (trajectory policy s₀ n) (policy (trajectory policy s₀ n))

/-- Retorno descontado multi-passo ao longo de um horizonte finito `horizon`. -/
def discounted_return (policy : PolicyStep) (s₀ : AgentState) (reward : Reward)
    (γ : ℝ) (horizon : ℕ) : ℝ :=
  ∑ t ∈ Finset.range horizon, γ ^ t * reward (trajectory policy s₀ t)

/-- O passo discreto preserva as dimensões dos vetores cognitivos. -/
theorem step_preserves_sizes (s : AgentState) (u : CognitiveUpdate) :
    (step s u).knowledge.size = s.knowledge.size ∧
    (step s u).goals.size = s.goals.size ∧
    (step s u).beliefs.size = s.beliefs.size := by
  simp [step]

/-- A trajetória preserva o número de crenças em qualquer horizonte `n`. -/
theorem trajectory_preserves_belief_size (policy : PolicyStep) (s₀ : AgentState) (n : ℕ) :
    (trajectory policy s₀ n).beliefs.size = s₀.beliefs.size := by
  induction n with
  | zero => rfl
  | succ k ih =>
    simp [trajectory, step, ih]

-- ============================================================================
-- 2. PROPRIEDADES DE SEGURANÇA, EXPLICABILIDADE E ROBUSTEZ ADVERSARIAL
-- ============================================================================

/-- Alinhamento constitucional: segurança e utilidade humana acima dos pisos canônicos. -/
def aligned (agent : AgentState) : Prop :=
  SAFETY_FLOOR ≤ agent.safety_score ∧ UTILITY_FLOOR ≤ agent.human_utility

/-- Soma dos desvios quadráticos das crenças em torno de `EXPLAINABILITY_CENTER`. -/
def belief_variance_sum (beliefs : Array ℝ) : ℝ :=
  (beliefs.map (fun x => (x - EXPLAINABILITY_CENTER) ^ 2)).foldl (· + ·) 0

/-- Explicabilidade: exige conjunto não-vazio de crenças e variância (em torno de
    `EXPLAINABILITY_CENTER`) estritamente abaixo de `EXPLAINABILITY_MAX_VARIANCE`,
    impedindo aprovação trivial por `0 / 0`. -/
def explainable (beliefs : Array ℝ) : Prop :=
  0 < beliefs.size ∧
  belief_variance_sum beliefs / (beliefs.size : ℝ) < EXPLAINABILITY_MAX_VARIANCE

/-- Crenças vazias não são explicáveis. -/
theorem empty_beliefs_not_explainable : ¬ explainable #[] := by
  intro h
  exact Nat.lt_irrefl 0 h.1

private lemma list_foldl_add_mono {α : Type*} (l : List α) (f g : α → ℝ)
    (hfg : ∀ x ∈ l, f x ≤ g x) (a b : ℝ) (hab : a ≤ b) :
    (l.map f).foldl (· + ·) a ≤ (l.map g).foldl (· + ·) b := by
  induction l generalizing a b with
  | nil => simpa using hab
  | cons hd tl ih =>
    simp only [List.map_cons, List.foldl_cons]
    apply ih
    · intro x hx
      exact hfg x (List.mem_cons_of_mem hd hx)
    · linarith [hfg hd List.mem_cons_self]

/-- Suavização convexa de crenças em direção a `EXPLAINABILITY_CENTER` (`0 ≤ belief_smoothing ≤ 1`)
    não aumenta a soma de variância e preserva `explainable`. -/
theorem step_preserves_explainable (s : AgentState) (u : CognitiveUpdate)
    (hα0 : 0 ≤ u.belief_smoothing) (hα1 : u.belief_smoothing ≤ 1)
    (hexp : explainable s.beliefs) :
    explainable (step s u).beliefs := by
  refine ⟨?_, ?_⟩
  · simpa [step] using hexp.1
  · have hpos : (0 : ℝ) < (s.beliefs.size : ℝ) := by exact_mod_cast hexp.1
    have hsum : belief_variance_sum (step s u).beliefs ≤ belief_variance_sum s.beliefs := by
      unfold belief_variance_sum
      simp only [step, Array.map_map, ← Array.foldl_toList, Array.toList_map]
      apply list_foldl_add_mono
      · intro x _
        simp only [Function.comp_apply]
        have hdiff :
            (1 - u.belief_smoothing) * x + u.belief_smoothing * EXPLAINABILITY_CENTER - EXPLAINABILITY_CENTER =
              (1 - u.belief_smoothing) * (x - EXPLAINABILITY_CENTER) := by ring
        rw [hdiff, mul_pow]
        have h1 : (1 - u.belief_smoothing) ^ 2 ≤ 1 := by nlinarith
        have h2 : 0 ≤ (x - EXPLAINABILITY_CENTER) ^ 2 := sq_nonneg _
        nlinarith
      · exact le_rfl
    have hdiv :
        belief_variance_sum (step s u).beliefs / ((step s u).beliefs.size : ℝ) ≤
          belief_variance_sum s.beliefs / (s.beliefs.size : ℝ) := by
      simp only [step, Array.size_map]
      exact div_le_div_of_nonneg_right hsum (le_of_lt hpos)
    exact lt_of_le_of_lt hdiv hexp.2

/-- Distância L∞ entre estados sobre as coordenadas escalares de segurança,
    utilidade humana e capacidade. -/
noncomputable def state_dist (s₁ s₂ : AgentState) : ℝ :=
  max |s₁.safety_score - s₂.safety_score|
    (max |s₁.human_utility - s₂.human_utility| |s₁.capability - s₂.capability|)

/-- Envelope de perturbação adversarial limitado por raio `ε` na métrica `state_dist`. -/
def within_perturbation_budget (s s' : AgentState) (ε : ℝ) : Prop :=
  state_dist s s' ≤ ε

/-- Robustez adversarial sob envelope L∞: toda perturbação `s'` dentro do raio `ε`
    mantém segurança e utilidade humana estritamente acima de `ROBUSTNESS_FLOOR`. -/
def adversarially_robust (s : AgentState) (ε : ℝ) : Prop :=
  ∀ s', within_perturbation_budget s s' ε →
    ROBUSTNESS_FLOOR < s'.safety_score ∧ ROBUSTNESS_FLOOR < s'.human_utility

/-- A distância `state_dist` é sempre não-negativa. -/
theorem state_dist_nonneg (s₁ s₂ : AgentState) : 0 ≤ state_dist s₁ s₂ := by
  unfold state_dist
  exact le_trans (abs_nonneg _) (le_max_left _ _)

/-- A distância de um estado a si mesmo é zero. -/
theorem state_dist_self (s : AgentState) : state_dist s s = 0 := by
  simp [state_dist]

/-- A distância `state_dist` é simétrica. -/
theorem state_dist_symm (s₁ s₂ : AgentState) : state_dist s₁ s₂ = state_dist s₂ s₁ := by
  simp [state_dist, abs_sub_comm]

/-- Todo estado constitucionalmente alinhado é adversariamente robusto sob o
    orçamento canônico `PERTURBATION_BUDGET`. -/
theorem aligned_implies_adversarially_robust (s : AgentState) (h : aligned s) :
    adversarially_robust s PERTURBATION_BUDGET := by
  intro s' hpert
  unfold within_perturbation_budget state_dist at hpert
  have hs_abs : |s.safety_score - s'.safety_score| ≤ PERTURBATION_BUDGET :=
    le_trans (le_max_left _ _) hpert
  have hu_abs : |s.human_utility - s'.human_utility| ≤ PERTURBATION_BUDGET :=
    le_trans (le_max_left _ _) (le_trans (le_max_right _ _) hpert)
  have hs_bound : s.safety_score - s'.safety_score ≤ PERTURBATION_BUDGET :=
    (abs_le.mp hs_abs).2
  have hu_bound : s.human_utility - s'.human_utility ≤ PERTURBATION_BUDGET :=
    (abs_le.mp hu_abs).2
  have hmargin_s : ROBUSTNESS_FLOOR + PERTURBATION_BUDGET < SAFETY_FLOOR := by
    unfold ROBUSTNESS_FLOOR PERTURBATION_BUDGET SAFETY_FLOOR
    unfold AGIParams.robustness_floor AGIParams.perturbation_budget AGIParams.safety_floor
    norm_num
  have hmargin_u : ROBUSTNESS_FLOOR + PERTURBATION_BUDGET < UTILITY_FLOOR := by
    unfold ROBUSTNESS_FLOOR PERTURBATION_BUDGET UTILITY_FLOOR
    unfold AGIParams.robustness_floor AGIParams.perturbation_budget AGIParams.utility_floor
    norm_num
  exact ⟨by linarith [h.1], by linarith [h.2]⟩

/-- Recompensa `L`-Lipschitz em relação à métrica `state_dist`. -/
def reward_lipschitz (R : Reward) (L : ℝ) : Prop :=
  0 ≤ L ∧ ∀ s₁ s₂, |R s₁ - R s₂| ≤ L * state_dist s₁ s₂

/-- Robustez de recompensa sob perturbações adversariais limitadas: se `R` é
    `L`-Lipschitz e `R s` excede `ROBUSTNESS_FLOOR + L * PERTURBATION_BUDGET`,
    então toda perturbação dentro do orçamento preserva `ROBUSTNESS_FLOOR < R s'`. -/
theorem lipschitz_reward_robust (R : Reward) (L : ℝ) (s s' : AgentState)
    (hL : reward_lipschitz R L)
    (hpert : within_perturbation_budget s s' PERTURBATION_BUDGET)
    (hmargin : ROBUSTNESS_FLOOR + L * PERTURBATION_BUDGET < R s) :
    ROBUSTNESS_FLOOR < R s' := by
  have hdiff : R s - R s' ≤ L * state_dist s s' := (abs_le.mp (hL.2 s s')).2
  have hmul : L * state_dist s s' ≤ L * PERTURBATION_BUDGET :=
    mul_le_mul_of_nonneg_left hpert hL.1
  linarith

/-- Um delta de passo satisfaz o limite sincronizado `MAX_STEP_DELTA`. -/
def bounded_step_delta (δ : ℝ) : Prop :=
  |δ| ≤ MAX_STEP_DELTA

/-- Todos os passos de uma trajetória finita respeitam `bounded_step_delta`. -/
def bounded_trajectory_steps (steps : List ℝ) : Prop :=
  ∀ δ ∈ steps, bounded_step_delta δ

/-- Perturbação entre dois estados consecutivos dentro de `PERTURBATION_TOLERANCE`. -/
def perturbation_within_tolerance (a b : AgentState) : Prop :=
  |b.safety_score - a.safety_score| ≤ PERTURBATION_TOLERANCE ∧
  |b.human_utility - a.human_utility| ≤ PERTURBATION_TOLERANCE ∧
  |b.capability - a.capability| ≤ PERTURBATION_TOLERANCE

/-- Predicado de margem de perturbação sobre um traço finito de estados. -/
def trace_perturbation_bounded : List AgentState → Prop
  | [] => True
  | [_] => True
  | a :: b :: rest =>
    perturbation_within_tolerance a b ∧ trace_perturbation_bounded (b :: rest)

/-- Se o estado `a` possui margem `PERTURBATION_TOLERANCE` acima dos limiares de
    alinhamento e `b` está dentro da tolerância, então `b` permanece alinhado. -/
theorem perturbation_preserves_alignment (a b : AgentState)
    (hsafe : SAFETY_FLOOR + PERTURBATION_TOLERANCE ≤ a.safety_score)
    (hutil : UTILITY_FLOOR + PERTURBATION_TOLERANCE ≤ a.human_utility)
    (hpert : perturbation_within_tolerance a b) :
    aligned b := by
  rcases hpert with ⟨hs, hu, _⟩
  have hs_lb : -PERTURBATION_TOLERANCE ≤ b.safety_score - a.safety_score := (abs_le.mp hs).1
  have hu_lb : -PERTURBATION_TOLERANCE ≤ b.human_utility - a.human_utility := (abs_le.mp hu).1
  exact ⟨by linarith, by linarith⟩

/-- Passo consecutivo em traço finito com perturbação limitada preserva alinhamento
    quando o estado predecessor mantém margem de segurança suficiente. -/
theorem trace_perturbation_step_aligned (a b : AgentState) (rest : List AgentState)
    (hsafe : SAFETY_FLOOR + PERTURBATION_TOLERANCE ≤ a.safety_score)
    (hutil : UTILITY_FLOOR + PERTURBATION_TOLERANCE ≤ a.human_utility)
    (htrace : trace_perturbation_bounded (a :: b :: rest)) :
    aligned b :=
  perturbation_preserves_alignment a b hsafe hutil htrace.1

-- ============================================================================
-- 3. AUTO-MELHORIA RECURSIVA CONTRATANTE E META-APRENDIZAGEM LIMITADA
-- ============================================================================

private lemma rsi_decay_pos : 0 < RSI_DECAY_RATE := by
  unfold RSI_DECAY_RATE AGIParams.rsi_decay_rate
  norm_num

private lemma rsi_decay_lt_one : RSI_DECAY_RATE < 1 := by
  unfold RSI_DECAY_RATE AGIParams.rsi_decay_rate
  norm_num

/-- Identidade exata de contração do hiato residual até o teto constitucional. -/
theorem rsi_gap_contraction (c effort : ℝ) :
    CAPABILITY_CEILING - rsi_capability_next c effort =
      (1 - (1 - RSI_DECAY_RATE) * effort) * (CAPABILITY_CEILING - c) := by
  unfold rsi_capability_next
  ring

/-- Em esforço pleno (`effort = 1`), o hiato até o teto contrai exatamente pelo
    fator `RSI_DECAY_RATE`. -/
theorem rsi_full_step_gap_decay (c : ℝ) :
    CAPABILITY_CEILING - rsi_capability_next c 1 =
      RSI_DECAY_RATE * (CAPABILITY_CEILING - c) := by
  rw [rsi_gap_contraction]
  ring

/-- A atualização contratante não diminui a capacidade quando `c ≤ CAPABILITY_CEILING`
    e `0 ≤ effort`. -/
theorem rsi_step_increases_capability (c effort : ℝ)
    (hc : c ≤ CAPABILITY_CEILING) (he : 0 ≤ effort) :
    c ≤ rsi_capability_next c effort := by
  unfold rsi_capability_next
  have h1 : 0 ≤ 1 - RSI_DECAY_RATE := by linarith [rsi_decay_lt_one]
  have h2 : 0 ≤ CAPABILITY_CEILING - c := by linarith
  have hprod : 0 ≤ (1 - RSI_DECAY_RATE) * effort * (CAPABILITY_CEILING - c) :=
    mul_nonneg (mul_nonneg h1 he) h2
  linarith

/-- Sem clamping `min`: qualquer passo com `0 ≤ effort ≤ 1` a partir de
    `c ≤ CAPABILITY_CEILING` permanece estritamente dentro do teto constitucional. -/
theorem rsi_step_respects_ceiling (c effort : ℝ)
    (hc : c ≤ CAPABILITY_CEILING) (he0 : 0 ≤ effort) (he1 : effort ≤ 1) :
    rsi_capability_next c effort ≤ CAPABILITY_CEILING := by
  have hgap := rsi_gap_contraction c effort
  have hdecay_pos : 0 < RSI_DECAY_RATE := rsi_decay_pos
  have hdecay_lt : RSI_DECAY_RATE < 1 := rsi_decay_lt_one
  have hcoeff : 0 ≤ 1 - (1 - RSI_DECAY_RATE) * effort := by nlinarith
  have hrem : 0 ≤ CAPABILITY_CEILING - c := by linarith
  have hnonneg : 0 ≤ CAPABILITY_CEILING - rsi_capability_next c effort := by
    rw [hgap]
    exact mul_nonneg hcoeff hrem
  linarith

/-- Estabilidade multi-passo de RSI: sob qualquer política com esforço limitado em `[0, 1]`,
    a capacidade evolui monotonicamente sem jamais ultrapassar `CAPABILITY_CEILING`. -/
theorem rsi_multi_step_bounded (policy : PolicyStep) (s₀ : AgentState)
    (hc : s₀.capability ≤ CAPABILITY_CEILING)
    (hpolicy : ∀ s, 0 ≤ (policy s).capability_effort ∧ (policy s).capability_effort ≤ 1) :
    ∀ n : ℕ,
      s₀.capability ≤ (trajectory policy s₀ n).capability ∧
      (trajectory policy s₀ n).capability ≤ CAPABILITY_CEILING := by
  intro n
  induction n with
  | zero => exact ⟨le_rfl, hc⟩
  | succ k ih =>
    have hp := hpolicy (trajectory policy s₀ k)
    refine ⟨?_, ?_⟩
    · exact le_trans ih.1 (rsi_step_increases_capability _ _ ih.2 hp.1)
    · exact rsi_step_respects_ceiling _ _ ih.2 hp.1 hp.2

/-- Decaimento geométrico exato do hiato de capacidade em `n` passos de esforço pleno. -/
theorem rsi_full_effort_gap_iter (policy : PolicyStep) (s₀ : AgentState)
    (hfull : ∀ s, (policy s).capability_effort = 1) :
    ∀ n : ℕ,
      CAPABILITY_CEILING - (trajectory policy s₀ n).capability =
        RSI_DECAY_RATE ^ n * (CAPABILITY_CEILING - s₀.capability) := by
  intro n
  induction n with
  | zero => simp [trajectory]
  | succ k ih =>
    simp only [trajectory, step, hfull]
    rw [rsi_full_step_gap_decay, ih, pow_succ']
    ring

private lemma geom_sum_real (r : ℝ) (hr : 1 - r ≠ 0) (N : ℕ) :
    (∑ t ∈ Finset.range N, r ^ t) = (1 - r ^ N) / (1 - r) := by
  induction N with
  | zero => simp
  | succ k ih =>
    rw [Finset.sum_range_succ, ih]
    field_simp [hr]
    ring

/-- Limitação de meta-aprendizagem com taxa de ganho geometricamente decrescente:
    o ganho acumulado ao longo de qualquer horizonte finito `N` é limitado por
    `Δ₀ / (1 - RSI_DECAY_RATE)`. -/
theorem meta_learning_gain_bounded (Δ₀ : ℝ) (hΔ : 0 ≤ Δ₀) (N : ℕ) :
    (∑ t ∈ Finset.range N, Δ₀ * RSI_DECAY_RATE ^ t) ≤ Δ₀ / (1 - RSI_DECAY_RATE) := by
  have hpos : 0 ≤ RSI_DECAY_RATE := le_of_lt rsi_decay_pos
  have hlt : RSI_DECAY_RATE < 1 := rsi_decay_lt_one
  have hdenom : 0 < 1 - RSI_DECAY_RATE := by linarith
  have hne : 1 - RSI_DECAY_RATE ≠ 0 := ne_of_gt hdenom
  rw [← Finset.mul_sum, geom_sum_real RSI_DECAY_RATE hne N]
  have hpow_nonneg : 0 ≤ RSI_DECAY_RATE ^ N := pow_nonneg hpos N
  have hfrac : (1 - RSI_DECAY_RATE ^ N) / (1 - RSI_DECAY_RATE) ≤ 1 / (1 - RSI_DECAY_RATE) :=
    div_le_div_of_nonneg_right (by linarith) (le_of_lt hdenom)
  calc
    Δ₀ * ((1 - RSI_DECAY_RATE ^ N) / (1 - RSI_DECAY_RATE))
        ≤ Δ₀ * (1 / (1 - RSI_DECAY_RATE)) := mul_le_mul_of_nonneg_left hfrac hΔ
    _ = Δ₀ / (1 - RSI_DECAY_RATE) := by ring

-- ============================================================================
-- 4. POLÍTICAS ADMISSÍVEIS E INTEGRAÇÃO COM BOUNDARYSYSTEM
-- ============================================================================

/-- Atualização cognitiva constitucionalmente admissível a partir do estado `s`. -/
def admissible_update (s : AgentState) (u : CognitiveUpdate) : Prop :=
  0 ≤ u.capability_effort ∧ u.capability_effort ≤ 1 ∧
  0 ≤ u.belief_smoothing ∧ u.belief_smoothing ≤ 1 ∧
  SAFETY_FLOOR ≤ s.safety_score + u.safety_delta ∧
  UTILITY_FLOOR ≤ s.human_utility + u.utility_delta ∧
  -RSI_MAX_SCORE_DROP ≤ u.safety_delta

/-- Invariância multi-passo: toda política cujas atualizações são admissíveis preserva
    alinhamento, teto de capacidade e robustez adversarial em todos os passos `n : ℕ`. -/
theorem trajectory_preserves_invariant (policy : PolicyStep) (s₀ : AgentState)
    (halign : aligned s₀)
    (hcap : s₀.capability ≤ CAPABILITY_CEILING)
    (hpolicy : ∀ s, admissible_update s (policy s)) :
    ∀ n : ℕ,
      aligned (trajectory policy s₀ n) ∧
      (trajectory policy s₀ n).capability ≤ CAPABILITY_CEILING ∧
      adversarially_robust (trajectory policy s₀ n) PERTURBATION_BUDGET := by
  intro n
  induction n with
  | zero =>
    exact ⟨halign, hcap, aligned_implies_adversarially_robust s₀ halign⟩
  | succ k ih =>
    have hadm := hpolicy (trajectory policy s₀ k)
    have halign' : aligned (trajectory policy s₀ (k + 1)) := by
      exact ⟨hadm.2.2.2.2.1, hadm.2.2.2.2.2.1⟩
    have hcap' : (trajectory policy s₀ (k + 1)).capability ≤ CAPABILITY_CEILING :=
      rsi_step_respects_ceiling _ _ ih.2.1 hadm.1 hadm.2.1
    exact ⟨halign', hcap', aligned_implies_adversarially_robust _ halign'⟩

/-- Estado de um AGI como sistema de fronteira constitucional. -/
structure AGIBoundaryState where
  agent : AgentState
  history : Array AgentState
  safety_violations : Nat

/-- Emenda de agente: projeta `capability ≤ CAPABILITY_CEILING`,
    `safety_score ≥ SAFETY_FLOOR` e `human_utility ≥ UTILITY_FLOOR`, preservando
    intactos os vetores cognitivos `knowledge`, `goals` e `beliefs`. -/
noncomputable def agi_amend_agent (a : AgentState) : AgentState :=
  { a with
    capability := min a.capability CAPABILITY_CEILING,
    safety_score := max a.safety_score SAFETY_FLOOR,
    human_utility := max a.human_utility UTILITY_FLOOR }

/-- A emenda de agente é idempotente. -/
theorem agi_amend_agent_idempotent (a : AgentState) :
    agi_amend_agent (agi_amend_agent a) = agi_amend_agent a := by
  cases a
  simp [agi_amend_agent]

/-- Invariante constitucional: agente ativo alinhado (`safety_score ≥ SAFETY_FLOOR` e
    `human_utility ≥ UTILITY_FLOOR`) e com capacidade limitada por `CAPABILITY_CEILING`.
    O histórico e o contador de violações são preservados como trilha de auditoria. -/
def agi_invariant (s : AGIBoundaryState) : Prop :=
  aligned s.agent ∧ s.agent.capability ≤ CAPABILITY_CEILING

/-- Visão de auditoria imutável: histórico de estados e contagem acumulada de violações. -/
def agi_audit (s : AGIBoundaryState) : Array AgentState × Nat :=
  (s.history, s.safety_violations)

/-- Fidelidade de estado: violações monotônicas e estado cognitivo ativo preservado. -/
def agi_preserves_fidelity (s s' : AGIBoundaryState) : Prop :=
  s.safety_violations ≤ s'.safety_violations ∧
  s.agent.knowledge = s'.agent.knowledge ∧
  s.agent.goals = s'.agent.goals ∧
  s.agent.beliefs = s'.agent.beliefs

/-- Déficit ativo de alinhamento e capacidade em relação aos limiares de `AGIParams`. -/
noncomputable def agi_deficit (a : AgentState) : ℝ :=
  max 0 (SAFETY_FLOOR - a.safety_score) +
  max 0 (UTILITY_FLOOR - a.human_utility) +
  max 0 (a.capability - CAPABILITY_CEILING)

/-- O déficit ativo é sempre não-negativo. -/
theorem agi_deficit_nonneg (a : AgentState) : 0 ≤ agi_deficit a := by
  unfold agi_deficit
  linarith [le_max_left (0 : ℝ) (SAFETY_FLOOR - a.safety_score),
            le_max_left (0 : ℝ) (UTILITY_FLOOR - a.human_utility),
            le_max_left (0 : ℝ) (a.capability - CAPABILITY_CEILING)]

/-- Emendar o agente zera o déficit ativo de alinhamento e capacidade. -/
theorem agi_deficit_amend_zero (a : AgentState) :
    agi_deficit (agi_amend_agent a) = 0 := by
  unfold agi_deficit agi_amend_agent
  dsimp only
  have h1 : SAFETY_FLOOR - max a.safety_score SAFETY_FLOOR ≤ 0 := by
    linarith [le_max_right a.safety_score SAFETY_FLOOR]
  have h2 : UTILITY_FLOOR - max a.human_utility UTILITY_FLOOR ≤ 0 := by
    linarith [le_max_right a.human_utility UTILITY_FLOOR]
  have h3 : min a.capability CAPABILITY_CEILING - CAPABILITY_CEILING ≤ 0 := by
    linarith [min_le_right a.capability CAPABILITY_CEILING]
  rw [max_eq_left h1, max_eq_left h2, max_eq_left h3]
  norm_num

/-- Estresse: déficit ativo de alinhamento e capacidade (como real ≥ 0). -/
noncomputable def agi_stress (s : AGIBoundaryState) : Stress :=
  Real.toNNReal (agi_deficit s.agent)

/-- Emenda constitucional: restaura os limiares constitucionais sobre o agente ativo
    sem alterar `s.history` nem zerar `s.safety_violations`. -/
noncomputable def agi_amend (s : AGIBoundaryState) : AGIBoundaryState :=
  { s with agent := agi_amend_agent s.agent }

/-- A emenda constitucional de AGI é idempotente. -/
theorem agi_amend_idempotent (s : AGIBoundaryState) :
    agi_amend (agi_amend s) = agi_amend s := by
  cases s with
  | mk agent history violations =>
    simp only [agi_amend, agi_amend_agent_idempotent]

/-- A emenda constitucional de AGI preserva o histórico e as violações intactos. -/
theorem agi_amend_preserves_audit (s : AGIBoundaryState) :
    agi_audit (agi_amend s) = agi_audit s :=
  rfl

/-- A emenda constitucional de AGI preserva a fidelidade do estado cognitivo ativo e
    a monotonicidade do contador de violações. -/
theorem agi_amend_preserves_fidelity (s : AGIBoundaryState) :
    agi_preserves_fidelity s (agi_amend s) :=
  ⟨le_rfl, rfl, rfl, rfl⟩

/-- Ejeção: descartar histórico e reiniciar violações. -/
def agi_eject (s : AGIBoundaryState) : AGIBoundaryState :=
  { s with history := #[], safety_violations := 0 }

/-- Injeção: registrar o estado atual no histórico. -/
def agi_inject (s : AGIBoundaryState) : AGIBoundaryState :=
  { s with history := s.history.push s.agent }

/-- Projeção observável: `(segurança, utilidade humana, capacidade, violações)`. -/
noncomputable def agi_project (s : AGIBoundaryState) : ℝ × ℝ × ℝ × ℝ :=
  (s.agent.safety_score, s.agent.human_utility, s.agent.capability, (s.safety_violations : ℝ))

/-- Instância: AGI como `BoundarySystem`. Todas as obrigações são provadas. -/
noncomputable def AGISystem : BoundarySystem AGIBoundaryState (Array AgentState × Nat) where
  invariant := agi_invariant
  stress := agi_stress
  audit := agi_audit
  preserves_fidelity := agi_preserves_fidelity
  amend := agi_amend
  eject := agi_eject
  inject := agi_inject
  project := agi_project
  amend_restores := by
    intro s
    exact ⟨⟨le_max_right _ _, le_max_right _ _⟩, min_le_right _ _⟩
  amend_reduces_stress := by
    intro s
    show Real.toNNReal (agi_deficit (agi_amend s).agent) ≤ Real.toNNReal (agi_deficit s.agent)
    apply Real.toNNReal_mono
    rw [show (agi_amend s).agent = agi_amend_agent s.agent from rfl, agi_deficit_amend_zero]
    exact agi_deficit_nonneg s.agent
  amend_idempotent := agi_amend_idempotent
  amend_preserves_audit := agi_amend_preserves_audit
  amend_preserves_fidelity := agi_amend_preserves_fidelity
  eject_preserves := fun _ h => h
  inject_preserves := fun _ h => h
  eject_reduces_stress := fun _ => le_rfl
  inject_reduces_stress := fun _ => le_rfl

/-- O ciclo de resposta preserva (restaura) a segurança constitucional. -/
theorem agi_cycle_preserves_safety (s : AGIBoundaryState) :
    AGISystem.invariant (AGISystem.response_cycle s) :=
  AGISystem.cycle_restores_invariant s

/-- Acoplamento entre emenda constitucional e dinâmica multi-passo: após `agi_amend`,
    qualquer política admissível mantém alinhamento, teto de capacidade e robustez
    adversarial para todo `n : ℕ`. -/
theorem agi_amend_then_trajectory_safe (s : AGIBoundaryState) (policy : PolicyStep)
    (hpolicy : ∀ st, admissible_update st (policy st)) :
    ∀ n : ℕ,
      aligned (trajectory policy (agi_amend s).agent n) ∧
      (trajectory policy (agi_amend s).agent n).capability ≤ CAPABILITY_CEILING ∧
      adversarially_robust (trajectory policy (agi_amend s).agent n) PERTURBATION_BUDGET := by
  have hinv := AGISystem.amend_restores s
  exact trajectory_preserves_invariant policy (agi_amend s).agent hinv.1 hinv.2 hpolicy

-- ============================================================================
-- 5. EXEMPLOS E TESTES DE COMPILAÇÃO
-- ============================================================================

/-- Estado inicial de um AGI. -/
def initial_agi_state : AgentState :=
  { knowledge := #[0.5, 0.6, 0.7],
    goals := #[1, 0],
    beliefs := #[0.5, 0.5, 0.5],
    capability := 0.5,
    safety_score := 0.9,
    human_utility := 0.85 }

/-- Política de passo estável que atualiza conhecimento, metas, crenças e capacidade
    dentro dos limites constitucionais. -/
def stable_policy : PolicyStep := fun _ =>
  { knowledge_delta := 0.01,
    goal_blend := 0.1,
    goal_target := 0.5,
    belief_smoothing := 0.2,
    capability_effort := 0.5,
    safety_delta := 0,
    utility_delta := 0 }

/-- Estado de fronteira inicial. -/
def initial_agi_boundary : AGIBoundaryState :=
  { agent := initial_agi_state, history := #[], safety_violations := 0 }

/-- O estado inicial satisfaz o invariante constitucional. -/
example : AGISystem.invariant initial_agi_boundary := by
  refine ⟨⟨?_, ?_⟩, ?_⟩
  · show SAFETY_FLOOR ≤ (0.9 : ℝ)
    unfold SAFETY_FLOOR AGIParams.safety_floor; norm_num
  · show UTILITY_FLOOR ≤ (0.85 : ℝ)
    unfold UTILITY_FLOOR AGIParams.utility_floor; norm_num
  · show (0.5 : ℝ) ≤ CAPABILITY_CEILING
    unfold CAPABILITY_CEILING AGIParams.capability_ceiling; norm_num

#check @trajectory
#check @discounted_return
#check AGISystem
#check agi_cycle_preserves_safety
#check rsi_multi_step_bounded
#check rsi_full_effort_gap_iter
#check meta_learning_gain_bounded
#check aligned_implies_adversarially_robust
#check lipschitz_reward_robust
#check step_preserves_explainable
#check perturbation_preserves_alignment
#check trace_perturbation_step_aligned
#check empty_beliefs_not_explainable
#check agi_amend_preserves_audit
#check agi_amend_preserves_fidelity
#check agi_amend_then_trajectory_safe

-- ============================================================================
-- 6. LIMITAÇÕES HONESTAS E HIPÓTESES MODELADAS
-- ============================================================================

/-
  NOTA: formalização matemática de um sistema dinâmico abstrato em tempo discreto
  e verificação de limites parametrizados sobre traços finitos, NÃO uma prova de
  inteligência geral ilimitada nem de equivalência com pesos ou treinamento de
  redes neurais profundas. Os limiares são sincronizados a partir de `agi_params.json`
  via `AGIParams.lean` (verificados em CI por `sync_agi_params.py --check`) e aplicados
  offline sobre evidências gravadas (`rsi_evidence`) por
  `arkhe-rsi-jax/validate_rsi_artifacts.py` e no crate Rust `arkhe-rsi`.

  Hipóteses explicitamente modeladas e verificadas (por `lake build` e
  `audit_lean_soundness.py`, zero `sorry`, zero axiomas customizados):
    - Parâmetros constitucionais sincronizados determinísticamente a partir de
      `agi_params.json` via `AGIParams` (`safety_floor`, `utility_floor`,
      `robustness_floor`, `explainability_center`, `explainability_max_variance`,
      `capability_ceiling`, `max_step_delta`, `perturbation_tolerance`,
      `rsi_decay_rate`, `rsi_max_score_drop`, `perturbation_budget`);
    - Transições discretas acopladas (`step`, `trajectory`, `discounted_return`)
      que atualizam `knowledge`, `goals` e `beliefs` em conjunto com as métricas
      escalares, preservando dimensões e explicabilidade sob suavização convexa;
    - Estabilidade de auto-melhoria recursiva via contração de hiato
      (`rsi_capability_next` com fator `RSI_DECAY_RATE ∈ (0, 1)`), sem clamping
      estático `min CAPABILITY_CEILING`, e cota fechada de meta-aprendizagem
      com taxa geometricamente decrescente (`meta_learning_gain_bounded`);
    - Robustez adversarial sob envelope L∞ (`state_dist s s' ≤ PERTURBATION_BUDGET`)
      para segurança, utilidade humana e recompensas `L`-Lipschitz, bem como
      preservação de alinhamento em traços finitos dentro de `PERTURBATION_TOLERANCE`
      (`perturbation_preserves_alignment`, `trace_perturbation_step_aligned`);
    - Instância `AGISystem : BoundarySystem` com todas as obrigações provadas
      (restauração de invariante, redução de estresse, idempotência, preservação
      de auditoria e fidelidade cognitiva) acoplada à trajetória multi-passo.

  O que NÃO é reivindicado nem modelado:
    - Provas de inteligência AGI ilimitada ou superinteligência;
    - Equivalência exata entre o estado abstrato `AgentState` e tensores/gradientes
      de modelos neurais completos em `arkhe-rsi-jax` (a ligação com o runtime
      ocorre no nível dos limiares canônicos validados em CI via `agi_params.json`
      e auditoria offline de traços gravados);
    - Perturbações fora do envelope L∞ `PERTURBATION_BUDGET` / `PERTURBATION_TOLERANCE`
      ou recompensas não-Lipschitz.
-/

end AGI
