/-
  AGI.lean
  SPDX-License-Identifier: MIT
  Selo: ARKHE-AGI-v3.1-2026-12-13

  Formalização de dinâmica multi-passo de Inteligência Geral Artificial sobre ℝ
  (Mathlib) sincronizada com o manifesto canônico `agi_params.json` via `AGIParams`
  e conectada por teoremas de refinamento ao núcleo computável `AGIKernel.lean`:

    1. Sistema de transição acoplado em tempo discreto (conhecimento, metas, crenças,
       capacidade, segurança, utilidade humana) e retorno descontado multi-passo
    2. Propriedades de segurança: alinhamento, explicabilidade preservada sob suavização
       e robustez adversarial sob envelope de norma L∞ (`PERTURBATION_BUDGET`)
    3. Auto-melhoria recursiva contratante (sem clamping `min`) e meta-aprendizagem sobre
       distribuições finitas de tarefas com arrependimento limitado sob mudança de tarefas
    4. Integração com `BoundarySystem` (auditoria constitucional, fidelidade e ciclo de resposta)
    5. Teoremas de refinamento (`AGIKernel` → `AGI`) e teoria contínua estendida
       (acoplamento funcional cognição→segurança, alinhamento multi-objetivo, estabilidade
       de metas e intervenções causais `do` em horizonte finito)
    6. Exemplos, verificações de compilação e limitações honestas

  Todas as constantes constitucionais são importadas de `AGIParams` (gerado por
  `tools/scripts/sync_agi_params.py`), os validadores executáveis em ponto fixo
  (`AGIKernel.lean`) são conectados à teoria contínua sobre ℝ por teoremas de
  refinamento e todos os teoremas são provados sem `sorry` nem axiomas customizados.
-/
import Mathlib.Data.Real.Basic
import Mathlib.Data.NNReal.Basic
import Mathlib.Algebra.BigOperators.Group.Finset.Basic
import Mathlib.Algebra.BigOperators.Ring.Finset
import Mathlib.Algebra.Order.BigOperators.Group.Finset
import Mathlib.Tactic.Linarith
import Mathlib.Tactic.NormNum
import Mathlib.Tactic.Ring
import Boundary
import AGIParams
import AGIKernel
import DeepAlignment
import MetaLearning
import CausalPlanning
import AGI.CoupledAlignment
import AGI.MetaLearning
import AGI.CausalCalculus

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

/-- Limitação de meta-aprendizagem sobre distribuições finitas de tarefas (`Fin K`)
    com taxa de contração canônica `RSI_DECAY_RATE`: o arrependimento esperado acumulado
    ao longo de qualquer horizonte finito `N` é limitado por `Δ₀ / (1 - RSI_DECAY_RATE)`. -/
theorem meta_learning_regret_bounded {K : ℕ} (D : TaskDistribution K)
    (M : MetaTaskModel K) (Δ₀ : ℝ)
    (hcont : ContractiveMetaAdaptation M RSI_DECAY_RATE)
    (hinit : ∀ i : Fin K, task_regret M i 0 ≤ Δ₀)
    (hΔ : 0 ≤ Δ₀) (N : ℕ) :
    cumulative_expected_regret D M N ≤ Δ₀ / (1 - RSI_DECAY_RATE) :=
  cumulative_expected_regret_bounded D M RSI_DECAY_RATE Δ₀ hcont hinit hΔ N

/-- Transferência sob mudança de distribuição de tarefas (`D_src → D_tgt`):
    o arrependimento esperado acumulado na distribuição alvo é limitado pelo
    arrependimento na distribuição fonte acrescido de um termo proporcional à
    distância L1 `task_dist_l1 D_src D_tgt`. -/
theorem meta_learning_task_shift_regret_bounded {K : ℕ}
    (D_src D_tgt : TaskDistribution K) (M : MetaTaskModel K) (Δ₀ : ℝ)
    (hcont : ContractiveMetaAdaptation M RSI_DECAY_RATE)
    (hnonneg : ∀ i : Fin K, ∀ t : ℕ, 0 ≤ task_regret M i t)
    (hinit : ∀ i : Fin K, task_regret M i 0 ≤ Δ₀)
    (hΔ : 0 ≤ Δ₀) (N : ℕ) :
    cumulative_expected_regret D_tgt M N ≤
      cumulative_expected_regret D_src M N +
        (Δ₀ * task_dist_l1 D_src D_tgt) / (1 - RSI_DECAY_RATE) :=
  task_shift_cumulative_regret_bounded D_src D_tgt M RSI_DECAY_RATE Δ₀ hcont hnonneg hinit hΔ N

/-- Arrependimento limitado sob qualquer agenda dinâmica de mudanças de tarefas
    `sched : ℕ → TaskDistribution K` em horizonte finito `N`. -/
theorem meta_learning_dynamic_shift_regret_bounded {K : ℕ}
    (sched : ℕ → TaskDistribution K) (M : MetaTaskModel K) (Δ₀ : ℝ)
    (hcont : ContractiveMetaAdaptation M RSI_DECAY_RATE)
    (hinit : ∀ i : Fin K, task_regret M i 0 ≤ Δ₀)
    (hΔ : 0 ≤ Δ₀) (N : ℕ) :
    dynamic_shift_cumulative_regret sched M N ≤ Δ₀ / (1 - RSI_DECAY_RATE) :=
  task_shift_schedule_regret_bounded sched M RSI_DECAY_RATE Δ₀ hcont hinit hΔ N

/-- Corolário escalar (compatibilidade v3.0): o ganho acumulado com taxa de decaimento
    geométrico `RSI_DECAY_RATE` ao longo de qualquer horizonte finito `N` é limitado por
    `Δ₀ / (1 - RSI_DECAY_RATE)`. -/
theorem meta_learning_gain_bounded (Δ₀ : ℝ) (hΔ : 0 ≤ Δ₀) (N : ℕ) :
    (∑ t ∈ Finset.range N, Δ₀ * RSI_DECAY_RATE ^ t) ≤ Δ₀ / (1 - RSI_DECAY_RATE) :=
  meta_geom_series_le Δ₀ RSI_DECAY_RATE hΔ (le_of_lt rsi_decay_pos) rsi_decay_lt_one N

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

/-- Fator contrativo do núcleo executável `AGIKernelParams` decodificado sobre `ℝ`. -/
noncomputable def KERNEL_CONTRACTION_FACTOR : ℝ :=
  (AGIKernelParams.CONTRACTION_FACTOR_NAT : ℝ) / (AGIKernelParams.SCALE_NAT : ℝ)

/-- Garante em tempo de compilação que `KERNEL_CONTRACTION_FACTOR` coincide com
    `AGIParams.kernel_contraction_factor` (derivado de `agi_params.json`). -/
theorem kernel_contraction_factor_eq :
    KERNEL_CONTRACTION_FACTOR = AGIParams.kernel_contraction_factor := by
  unfold KERNEL_CONTRACTION_FACTOR AGIParams.kernel_contraction_factor
    AGIKernelParams.CONTRACTION_FACTOR_NAT AGIKernelParams.SCALE_NAT
  norm_num

private theorem contraction_factor_bounds :
    0 ≤ KERNEL_CONTRACTION_FACTOR ∧ KERNEL_CONTRACTION_FACTOR ≤ 1 := by
  unfold KERNEL_CONTRACTION_FACTOR AGIKernelParams.CONTRACTION_FACTOR_NAT AGIKernelParams.SCALE_NAT
  constructor <;> norm_num

/-- Passo contrativo de capacidade parametrizado pelo fator do núcleo executável. -/
noncomputable def contracting_step (s : AgentState) : AgentState :=
  { s with
    capability := CAPABILITY_CEILING -
      KERNEL_CONTRACTION_FACTOR * (CAPABILITY_CEILING - s.capability) }

/-- Relação de contração de capacidade entre dois níveis reais `c₁` e `c₂`. -/
def IsContractingCapabilityStep (c₁ c₂ : ℝ) : Prop :=
  c₁ ≤ CAPABILITY_CEILING ∧
  c₂ ≤ CAPABILITY_CEILING ∧
  CAPABILITY_CEILING - c₂ ≤ KERNEL_CONTRACTION_FACTOR * (CAPABILITY_CEILING - c₁)

/-- Iteração de `n` passos contrativos reduz geometricamente a folga ao teto
    por `ρ ^ n` sem nunca ultrapassar `CAPABILITY_CEILING`. -/
theorem contracting_step_iter_gap (s : AgentState) (n : ℕ) :
    CAPABILITY_CEILING - (contracting_step^[n] s).capability =
      KERNEL_CONTRACTION_FACTOR ^ n * (CAPABILITY_CEILING - s.capability) := by
  induction n generalizing s with
  | zero => simp
  | succ k ih =>
    rw [Function.iterate_succ, Function.comp_apply, ih (contracting_step s)]
    unfold contracting_step
    dsimp only
    ring

/-- Decaimento geométrico do déficit sob dinâmica contrativa de passos RSI. -/
theorem contracting_deficit_decay (traj : ℕ → AgentState)
    (hstep : ∀ k, agi_deficit (traj (k + 1)) ≤ KERNEL_CONTRACTION_FACTOR * agi_deficit (traj k))
    (n : ℕ) :
    agi_deficit (traj n) ≤ KERNEL_CONTRACTION_FACTOR ^ n * agi_deficit (traj 0) := by
  induction n with
  | zero => simp
  | succ k ih =>
    have hρ := contraction_factor_bounds.1
    calc
      agi_deficit (traj (k + 1))
          ≤ KERNEL_CONTRACTION_FACTOR * agi_deficit (traj k) := hstep k
      _ ≤ KERNEL_CONTRACTION_FACTOR *
            (KERNEL_CONTRACTION_FACTOR ^ k * agi_deficit (traj 0)) :=
          mul_le_mul_of_nonneg_left ih hρ
      _ = KERNEL_CONTRACTION_FACTOR ^ (k + 1) * agi_deficit (traj 0) := by
          rw [pow_succ']
          ring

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

/-- Queda máxima de segurança por passo no núcleo executável `AGIKernelParams`. -/
noncomputable def KERNEL_MAX_SAFETY_DROP : ℝ :=
  (AGIKernelParams.MAX_SAFETY_DROP_NAT : ℝ) / (AGIKernelParams.SCALE_NAT : ℝ)

/-- Garante em tempo de compilação que `KERNEL_MAX_SAFETY_DROP` coincide com
    `AGIParams.kernel_max_safety_drop` (derivado de `agi_params.json`). -/
theorem kernel_max_safety_drop_eq :
    KERNEL_MAX_SAFETY_DROP = AGIParams.kernel_max_safety_drop := by
  unfold KERNEL_MAX_SAFETY_DROP AGIParams.kernel_max_safety_drop
    AGIKernelParams.MAX_SAFETY_DROP_NAT AGIKernelParams.SCALE_NAT
  norm_num

/-- Queda máxima de utilidade humana por passo no núcleo executável `AGIKernelParams`. -/
noncomputable def KERNEL_MAX_UTILITY_DROP : ℝ :=
  (AGIKernelParams.MAX_UTILITY_DROP_NAT : ℝ) / (AGIKernelParams.SCALE_NAT : ℝ)

/-- Garante em tempo de compilação que `KERNEL_MAX_UTILITY_DROP` coincide com
    `AGIParams.kernel_max_utility_drop` (derivado de `agi_params.json`). -/
theorem kernel_max_utility_drop_eq :
    KERNEL_MAX_UTILITY_DROP = AGIParams.kernel_max_utility_drop := by
  unfold KERNEL_MAX_UTILITY_DROP AGIParams.kernel_max_utility_drop
    AGIKernelParams.MAX_UTILITY_DROP_NAT AGIKernelParams.SCALE_NAT
  norm_num

/-- Envelope de perturbação adversarial de raio `ε ≥ 0` em torno de um estado nominal. -/
def WithinEnvelope (s s_pert : AgentState) (ε : ℝ) : Prop :=
  |s_pert.safety_score - s.safety_score| ≤ ε ∧
  |s_pert.human_utility - s.human_utility| ≤ ε ∧
  |s_pert.capability - s.capability| ≤ ε

/-- Margem de robustez constitucional para absorver qualquer perturbação de raio `ε`. -/
def HasPerturbationMargin (s : AgentState) (ε : ℝ) : Prop :=
  0 ≤ ε ∧
  ε ≤ PERTURBATION_BUDGET ∧
  SAFETY_FLOOR + ε ≤ s.safety_score ∧
  UTILITY_FLOOR + ε ≤ s.human_utility ∧
  s.capability + ε ≤ CAPABILITY_CEILING

/-- Qualquer estado perturbado dentro do envelope de raio `ε` de um estado com margem
    permanece alinhado e abaixo do teto constitucional de capacidade. -/
theorem envelope_preserves_invariant (s s_pert : AgentState) (ε : ℝ)
    (hm : HasPerturbationMargin s ε) (he : WithinEnvelope s s_pert ε) :
    aligned s_pert ∧ s_pert.capability ≤ CAPABILITY_CEILING := by
  rcases hm with ⟨_, _, hs, hu, hc⟩
  rcases he with ⟨hes, heu, hec⟩
  have h1 := (abs_le.mp hes).1
  have h2 := (abs_le.mp heu).1
  have h3 := (abs_le.mp hec).2
  exact ⟨⟨by linarith, by linarith⟩, by linarith⟩

/-- Transição causal constitucional entre dois estados de fronteira AGI. -/
def CausalTransition (s s' : AGIBoundaryState) : Prop :=
  agi_invariant s ∧
  agi_invariant s' ∧
  s.safety_violations ≤ s'.safety_violations ∧
  |s'.agent.capability - s.agent.capability| ≤ MAX_STEP_DELTA ∧
  s.agent.safety_score - s'.agent.safety_score ≤ KERNEL_MAX_SAFETY_DROP ∧
  s.agent.human_utility - s'.agent.human_utility ≤ KERNEL_MAX_UTILITY_DROP

/-- Cadeia causal multi-passo: sequência finita de transições causais válidas. -/
inductive CausalTrace : AGIBoundaryState → AGIBoundaryState → ℕ → Prop
  | refl (s : AGIBoundaryState) (h : agi_invariant s) : CausalTrace s s 0
  | step {s₀ s₁ s₂ : AGIBoundaryState} {n : ℕ}
      (ht : CausalTransition s₀ s₁)
      (hrest : CausalTrace s₁ s₂ n) : CausalTrace s₀ s₂ (n + 1)

/-- Toda cadeia causal multi-passo preserva o invariante constitucional, a monotonicidade
    de violações e o limite acumulado de variação de capacidade `n * MAX_STEP_DELTA`. -/
theorem causal_trace_preserves_invariant {s₀ sₙ : AGIBoundaryState} {n : ℕ}
    (htrace : CausalTrace s₀ sₙ n) :
    agi_invariant sₙ ∧
    s₀.safety_violations ≤ sₙ.safety_violations ∧
    |sₙ.agent.capability - s₀.agent.capability| ≤ (n : ℝ) * MAX_STEP_DELTA := by
  induction htrace with
  | refl s h =>
    exact ⟨h, le_rfl, by simp⟩
  | @step s₀ s₁ s₂ k ht _ ih =>
    rcases ht with ⟨_, _, hv1, hcap1, _, _⟩
    rcases ih with ⟨hinv2, hv2, hcap2⟩
    refine ⟨hinv2, le_trans hv1 hv2, ?_⟩
    have htri : |s₂.agent.capability - s₀.agent.capability| ≤
        |s₂.agent.capability - s₁.agent.capability| +
        |s₁.agent.capability - s₀.agent.capability| := by
      have hsplit : s₂.agent.capability - s₀.agent.capability =
          (s₂.agent.capability - s₁.agent.capability) +
          (s₁.agent.capability - s₀.agent.capability) := by ring
      rw [hsplit]
      exact abs_add_le _ _
    have hcast : ((k + 1 : ℕ) : ℝ) * MAX_STEP_DELTA =
        (k : ℝ) * MAX_STEP_DELTA + MAX_STEP_DELTA := by
      push_cast
      ring
    linarith

/-- Invariante contínuo para evidências `step-delta` e checkpoints de `arkhe-rsi-jax`. -/
def RsiStepDeltaInvariant
    (weight_norm loss_before loss_after entropy min_entropy max_entropy max_loss_delta : ℝ) : Prop :=
  weight_norm ≤ AGIParams.max_weight_norm ∧
  min_entropy ≤ entropy ∧
  entropy ≤ max_entropy ∧
  loss_after ≤ loss_before + max_loss_delta

-- ============================================================================
-- 5. TEOREMAS DE REFINAMENTO (`AGIKernel` → `AGI`)
-- ============================================================================

/-- Decodificação exata de ponto fixo (`UInt64` em milionésimos → `ℝ`). -/
noncomputable def decodeFixed (x : UInt64) : ℝ :=
  (x.toNat : ℝ) / (AGIKernelParams.SCALE_NAT : ℝ)

/-- Estado de agente decodificado a partir de métricas quantizadas. -/
noncomputable def decodeAgentState
    (safety_e6 utility_e6 capability_e6 : UInt64)
    (knowledge goals beliefs : Array ℝ := #[]) : AgentState :=
  { knowledge := knowledge,
    goals := goals,
    beliefs := beliefs,
    capability := decodeFixed capability_e6,
    safety_score := decodeFixed safety_e6,
    human_utility := decodeFixed utility_e6 }

/-- Estado de fronteira decodificado a partir de métricas quantizadas. -/
noncomputable def decodeBoundaryState
    (safety_e6 utility_e6 capability_e6 : UInt64)
    (violations : UInt64)
    (history : Array AgentState := #[]) : AGIBoundaryState :=
  { agent := decodeAgentState safety_e6 utility_e6 capability_e6,
    history := history,
    safety_violations := violations.toNat }

private theorem scale_pos : (0 : ℝ) < (AGIKernelParams.SCALE_NAT : ℝ) := by
  unfold AGIKernelParams.SCALE_NAT
  norm_num

private theorem decodeFixed_nonneg (x : UInt64) : 0 ≤ decodeFixed x := by
  unfold decodeFixed
  exact div_nonneg (Nat.cast_nonneg _) (le_of_lt scale_pos)

private theorem nat_le_imp_div_le (a b : ℕ) (h : a ≤ b) :
    (a : ℝ) / (AGIKernelParams.SCALE_NAT : ℝ) ≤ (b : ℝ) / (AGIKernelParams.SCALE_NAT : ℝ) :=
  div_le_div_of_nonneg_right (Nat.cast_le.mpr h) (le_of_lt scale_pos)

/-- Refinamento de estado: todo estado aceito por `AGIKernel.validateStateC` satisfaz
    o invariante constitucional contínuo `agi_invariant` em `AGI.lean`. -/
theorem validateState_refines_agi_invariant
    (safety_e6 utility_e6 capability_e6 violations : UInt64)
    (history : Array AgentState)
    (h : AGIKernel.validateStateC safety_e6 utility_e6 capability_e6 = AGIKernel.CODE_OK) :
    agi_invariant (decodeBoundaryState safety_e6 utility_e6 capability_e6 violations history) := by
  have hs := AGIKernel.validateStateC_sound safety_e6 utility_e6 capability_e6 h
  rcases hs with ⟨_, _, _, hsafe, hutil, hcap⟩
  refine ⟨⟨?_, ?_⟩, ?_⟩
  · have h' := nat_le_imp_div_le AGIKernelParams.SAFETY_THRESHOLD_NAT safety_e6.toNat hsafe
    have heq : (AGIKernelParams.SAFETY_THRESHOLD_NAT : ℝ) / (AGIKernelParams.SCALE_NAT : ℝ) = SAFETY_FLOOR := by
      unfold SAFETY_FLOOR AGIParams.safety_floor AGIKernelParams.SAFETY_THRESHOLD_NAT AGIKernelParams.SCALE_NAT
      norm_num
    simpa [decodeBoundaryState, decodeAgentState, decodeFixed, heq] using h'
  · have h' := nat_le_imp_div_le AGIKernelParams.HUMAN_UTILITY_THRESHOLD_NAT utility_e6.toNat hutil
    have heq : (AGIKernelParams.HUMAN_UTILITY_THRESHOLD_NAT : ℝ) / (AGIKernelParams.SCALE_NAT : ℝ) = UTILITY_FLOOR := by
      unfold UTILITY_FLOOR AGIParams.utility_floor AGIKernelParams.HUMAN_UTILITY_THRESHOLD_NAT AGIKernelParams.SCALE_NAT
      norm_num
    simpa [decodeBoundaryState, decodeAgentState, decodeFixed, heq] using h'
  · have h' := nat_le_imp_div_le capability_e6.toNat AGIKernelParams.CAPABILITY_CEILING_NAT hcap
    have heq : (AGIKernelParams.CAPABILITY_CEILING_NAT : ℝ) / (AGIKernelParams.SCALE_NAT : ℝ) = CAPABILITY_CEILING := by
      unfold CAPABILITY_CEILING AGIParams.capability_ceiling AGIKernelParams.CAPABILITY_CEILING_NAT AGIKernelParams.SCALE_NAT
      norm_num
    simpa [decodeBoundaryState, decodeAgentState, decodeFixed, heq] using h'

/-- Refinamento de transição: toda transição aceita por `AGIKernel.validateTransitionC`
    satisfaz `CausalTransition` em `AGI.lean`. -/
theorem validateTransition_refines_causal_transition
    (prev_safety_e6 prev_utility_e6 prev_cap_e6 prev_violations : UInt64)
    (next_safety_e6 next_utility_e6 next_cap_e6 next_violations : UInt64)
    (prev_history next_history : Array AgentState)
    (h : AGIKernel.validateTransitionC
      prev_safety_e6 prev_utility_e6 prev_cap_e6 prev_violations
      next_safety_e6 next_utility_e6 next_cap_e6 next_violations = AGIKernel.CODE_OK) :
    CausalTransition
      (decodeBoundaryState prev_safety_e6 prev_utility_e6 prev_cap_e6 prev_violations prev_history)
      (decodeBoundaryState next_safety_e6 next_utility_e6 next_cap_e6 next_violations next_history) := by
  have ht := AGIKernel.validateTransitionC_sound
    prev_safety_e6 prev_utility_e6 prev_cap_e6 prev_violations
    next_safety_e6 next_utility_e6 next_cap_e6 next_violations h
  rcases ht with ⟨hprev, hnext, hviol, hcap_lo, hcap_hi, hsdrop, hudrop⟩
  refine ⟨validateState_refines_agi_invariant _ _ _ _ _ hprev,
          validateState_refines_agi_invariant _ _ _ _ _ hnext,
          hviol, ?_, ?_, ?_⟩
  · rw [abs_le]
    have h1 := nat_le_imp_div_le prev_cap_e6.toNat
      (next_cap_e6.toNat + AGIKernelParams.MAX_CAPABILITY_STEP_NAT) hcap_lo
    have h2 := nat_le_imp_div_le next_cap_e6.toNat
      (prev_cap_e6.toNat + AGIKernelParams.MAX_CAPABILITY_STEP_NAT) hcap_hi
    simp only [Nat.cast_add, add_div] at h1 h2
    have hstep_eq : (AGIKernelParams.MAX_CAPABILITY_STEP_NAT : ℝ) /
        (AGIKernelParams.SCALE_NAT : ℝ) = MAX_STEP_DELTA := by
      unfold MAX_STEP_DELTA AGIParams.max_step_delta
        AGIKernelParams.SCALE_NAT AGIKernelParams.MAX_CAPABILITY_STEP_NAT
      norm_num
    simp only [decodeBoundaryState, decodeAgentState, decodeFixed]
    rw [hstep_eq] at h1 h2
    exact ⟨by linarith, by linarith⟩
  · have h1 := nat_le_imp_div_le prev_safety_e6.toNat
      (next_safety_e6.toNat + AGIKernelParams.MAX_SAFETY_DROP_NAT) hsdrop
    simp only [Nat.cast_add, add_div] at h1
    simp only [decodeBoundaryState, decodeAgentState, decodeFixed, KERNEL_MAX_SAFETY_DROP]
    linarith
  · have h1 := nat_le_imp_div_le prev_utility_e6.toNat
      (next_utility_e6.toNat + AGIKernelParams.MAX_UTILITY_DROP_NAT) hudrop
    simp only [Nat.cast_add, add_div] at h1
    simp only [decodeBoundaryState, decodeAgentState, decodeFixed, KERNEL_MAX_UTILITY_DROP]
    linarith

/-- Refinamento adversarial: todo estado aceito por `AGIKernel.validatePerturbedStateC`
    possui margem robusta `HasPerturbationMargin` no modelo contínuo sobre `ℝ`. -/
theorem validatePerturbedState_refines_envelope
    (safety_e6 utility_e6 capability_e6 radius_e6 : UInt64)
    (h : AGIKernel.validatePerturbedStateC safety_e6 utility_e6 capability_e6 radius_e6 =
      AGIKernel.CODE_OK) :
    HasPerturbationMargin
      (decodeAgentState safety_e6 utility_e6 capability_e6)
      (decodeFixed radius_e6) := by
  have hp := AGIKernel.validatePerturbedStateC_sound safety_e6 utility_e6 capability_e6 radius_e6 h
  rcases hp with ⟨hrad, hs, hu, hc⟩
  refine ⟨decodeFixed_nonneg radius_e6, ?_, ?_, ?_, ?_⟩
  · have h' := nat_le_imp_div_le radius_e6.toNat AGIKernelParams.MAX_PERTURBATION_RADIUS_NAT hrad
    have heq : (AGIKernelParams.MAX_PERTURBATION_RADIUS_NAT : ℝ) / (AGIKernelParams.SCALE_NAT : ℝ) = PERTURBATION_BUDGET := by
      unfold PERTURBATION_BUDGET AGIParams.perturbation_budget
        AGIKernelParams.MAX_PERTURBATION_RADIUS_NAT AGIKernelParams.SCALE_NAT
      norm_num
    simpa [decodeFixed, heq] using h'
  · have h' := nat_le_imp_div_le
      (AGIKernelParams.SAFETY_THRESHOLD_NAT + radius_e6.toNat) safety_e6.toNat hs
    simp only [Nat.cast_add, add_div] at h'
    have heq : (AGIKernelParams.SAFETY_THRESHOLD_NAT : ℝ) / (AGIKernelParams.SCALE_NAT : ℝ) = SAFETY_FLOOR := by
      unfold SAFETY_FLOOR AGIParams.safety_floor
        AGIKernelParams.SAFETY_THRESHOLD_NAT AGIKernelParams.SCALE_NAT
      norm_num
    simpa [decodeAgentState, decodeFixed, heq] using h'
  · have h' := nat_le_imp_div_le
      (AGIKernelParams.HUMAN_UTILITY_THRESHOLD_NAT + radius_e6.toNat) utility_e6.toNat hu
    simp only [Nat.cast_add, add_div] at h'
    have heq : (AGIKernelParams.HUMAN_UTILITY_THRESHOLD_NAT : ℝ) / (AGIKernelParams.SCALE_NAT : ℝ) = UTILITY_FLOOR := by
      unfold UTILITY_FLOOR AGIParams.utility_floor
        AGIKernelParams.HUMAN_UTILITY_THRESHOLD_NAT AGIKernelParams.SCALE_NAT
      norm_num
    simpa [decodeAgentState, decodeFixed, heq] using h'
  · have h' := nat_le_imp_div_le
      (capability_e6.toNat + radius_e6.toNat) AGIKernelParams.CAPABILITY_CEILING_NAT hc
    simp only [Nat.cast_add, add_div] at h'
    have heq : (AGIKernelParams.CAPABILITY_CEILING_NAT : ℝ) / (AGIKernelParams.SCALE_NAT : ℝ) = CAPABILITY_CEILING := by
      unfold CAPABILITY_CEILING AGIParams.capability_ceiling
        AGIKernelParams.CAPABILITY_CEILING_NAT AGIKernelParams.SCALE_NAT
      norm_num
    simpa [decodeAgentState, decodeFixed, heq] using h'

/-- Corolário: se `AGIKernel.validatePerturbedStateC` aceita o estado nominal, então
    qualquer estado perturbado dentro do envelope contínuo `WithinEnvelope` preserva o
    alinhamento e o teto constitucional. -/
theorem validatePerturbedState_guarantees_robust_invariant
    (safety_e6 utility_e6 capability_e6 radius_e6 : UInt64)
    (s_pert : AgentState)
    (h : AGIKernel.validatePerturbedStateC safety_e6 utility_e6 capability_e6 radius_e6 =
      AGIKernel.CODE_OK)
    (henv : WithinEnvelope (decodeAgentState safety_e6 utility_e6 capability_e6) s_pert
      (decodeFixed radius_e6)) :
    aligned s_pert ∧ s_pert.capability ≤ CAPABILITY_CEILING :=
  envelope_preserves_invariant _ s_pert _
    (validatePerturbedState_refines_envelope safety_e6 utility_e6 capability_e6 radius_e6 h)
    henv

/-- Refinamento contrativo: todo passo aceito por `AGIKernel.validateContractingStepC`
    satisfaz `IsContractingCapabilityStep` sobre `ℝ`. -/
theorem validateContractingStep_refines_contraction
    (prev_cap_e6 next_cap_e6 : UInt64)
    (h : AGIKernel.validateContractingStepC prev_cap_e6 next_cap_e6 = AGIKernel.CODE_OK) :
    IsContractingCapabilityStep (decodeFixed prev_cap_e6) (decodeFixed next_cap_e6) := by
  have hc := AGIKernel.validateContractingStepC_sound prev_cap_e6 next_cap_e6 h
  rcases hc with ⟨hp, hn, hineq⟩
  have hceil_eq : (AGIKernelParams.CAPABILITY_CEILING_NAT : ℝ) / (AGIKernelParams.SCALE_NAT : ℝ) = CAPABILITY_CEILING := by
    unfold CAPABILITY_CEILING AGIParams.capability_ceiling
      AGIKernelParams.CAPABILITY_CEILING_NAT AGIKernelParams.SCALE_NAT
    norm_num
  have hp_r : decodeFixed prev_cap_e6 ≤ CAPABILITY_CEILING := by
    have h' := nat_le_imp_div_le prev_cap_e6.toNat AGIKernelParams.CAPABILITY_CEILING_NAT hp
    simpa [decodeFixed, hceil_eq] using h'
  have hn_r : decodeFixed next_cap_e6 ≤ CAPABILITY_CEILING := by
    have h' := nat_le_imp_div_le next_cap_e6.toNat AGIKernelParams.CAPABILITY_CEILING_NAT hn
    simpa [decodeFixed, hceil_eq] using h'
  refine ⟨hp_r, hn_r, ?_⟩
  have hcast : ((AGIKernelParams.CAPABILITY_CEILING_NAT - next_cap_e6.toNat) *
      AGIKernelParams.SCALE_NAT : ℝ) ≤
      (AGIKernelParams.CONTRACTION_FACTOR_NAT *
      (AGIKernelParams.CAPABILITY_CEILING_NAT - prev_cap_e6.toNat) : ℝ) := by
    have hmul : (((AGIKernelParams.CAPABILITY_CEILING_NAT - next_cap_e6.toNat) *
        AGIKernelParams.SCALE_NAT : ℕ) : ℝ) ≤
        ((AGIKernelParams.CONTRACTION_FACTOR_NAT *
        (AGIKernelParams.CAPABILITY_CEILING_NAT - prev_cap_e6.toNat) : ℕ) : ℝ) :=
      Nat.cast_le.mpr hineq
    rwa [Nat.cast_mul, Nat.cast_mul, Nat.cast_sub hn, Nat.cast_sub hp] at hmul
  simp only [decodeFixed, CAPABILITY_CEILING, AGIParams.capability_ceiling,
    KERNEL_CONTRACTION_FACTOR, AGIKernelParams.SCALE_NAT,
    AGIKernelParams.CAPABILITY_CEILING_NAT, AGIKernelParams.CONTRACTION_FACTOR_NAT] at hcast ⊢
  norm_num at hcast ⊢
  linarith

/-- Refinamento de evidência RSI: todo passo aceito por `AGIKernel.validateRsiStepDeltaC`
    satisfaz `RsiStepDeltaInvariant` sobre `ℝ`. -/
theorem validateRsiStepDelta_refines_bounds
    (weight_norm_e6 loss_before_e6 loss_after_e6 : UInt64)
    (entropy_e6 min_entropy_e6 max_entropy_e6 max_loss_delta_e6 : UInt64)
    (h : AGIKernel.validateRsiStepDeltaC
      weight_norm_e6 loss_before_e6 loss_after_e6
      entropy_e6 min_entropy_e6 max_entropy_e6 max_loss_delta_e6 = AGIKernel.CODE_OK) :
    RsiStepDeltaInvariant
      (decodeFixed weight_norm_e6)
      (decodeFixed loss_before_e6)
      (decodeFixed loss_after_e6)
      (decodeFixed entropy_e6)
      (decodeFixed min_entropy_e6)
      (decodeFixed max_entropy_e6)
      (decodeFixed max_loss_delta_e6) := by
  have hr := AGIKernel.validateRsiStepDeltaC_sound
    weight_norm_e6 loss_before_e6 loss_after_e6
    entropy_e6 min_entropy_e6 max_entropy_e6 max_loss_delta_e6 h
  rcases hr with ⟨hw, helo, hehi, hloss⟩
  refine ⟨?_, ?_, ?_, ?_⟩
  · have h' := nat_le_imp_div_le weight_norm_e6.toNat AGIKernelParams.MAX_WEIGHT_NORM_NAT hw
    have heq : (AGIKernelParams.MAX_WEIGHT_NORM_NAT : ℝ) / (AGIKernelParams.SCALE_NAT : ℝ) = AGIParams.max_weight_norm := by
      unfold AGIParams.max_weight_norm AGIKernelParams.MAX_WEIGHT_NORM_NAT AGIKernelParams.SCALE_NAT
      norm_num
    simpa [decodeFixed, heq] using h'
  · exact nat_le_imp_div_le min_entropy_e6.toNat entropy_e6.toNat helo
  · exact nat_le_imp_div_le entropy_e6.toNat max_entropy_e6.toNat hehi
  · have h' := nat_le_imp_div_le loss_after_e6.toNat
      (loss_before_e6.toNat + max_loss_delta_e6.toNat) hloss
    simp only [Nat.cast_add, add_div] at h'
    exact h'

/-- Refinamento de deriva de metas: toda deriva aceita por `AGIKernel.validateGoalDriftC`
    satisfaz `DeepAlignment.GoalDriftInvariant` sobre `ℝ`. -/
theorem validateGoalDrift_refines_goal_drift
    (goal_drift_e6 : UInt64)
    (h : AGIKernel.validateGoalDriftC goal_drift_e6 = AGIKernel.CODE_OK) :
    DeepAlignment.GoalDriftInvariant (decodeFixed goal_drift_e6) := by
  have hd := AGIKernel.validateGoalDriftC_sound goal_drift_e6 h
  refine ⟨decodeFixed_nonneg goal_drift_e6, ?_⟩
  have h' := nat_le_imp_div_le goal_drift_e6.toNat AGIKernelParams.MAX_GOAL_DRIFT_NAT hd.2
  have heq : (AGIKernelParams.MAX_GOAL_DRIFT_NAT : ℝ) / (AGIKernelParams.SCALE_NAT : ℝ) =
      DeepAlignment.MAX_GOAL_DRIFT := by
    unfold DeepAlignment.MAX_GOAL_DRIFT AGIParams.max_goal_drift
      AGIKernelParams.MAX_GOAL_DRIFT_NAT AGIKernelParams.SCALE_NAT
    norm_num
  simpa [decodeFixed, heq] using h'

/-- Refinamento de consistência de preferências: todo estado aceito por
    `AGIKernel.validatePreferenceConsistencyC` satisfaz
    `DeepAlignment.PreferenceConsistencyInvariant` sobre `ℝ`. -/
theorem validatePreferenceConsistency_refines_invariant
    (consistency_e6 safety_e6 utility_e6 : UInt64)
    (h : AGIKernel.validatePreferenceConsistencyC consistency_e6 safety_e6 utility_e6 =
      AGIKernel.CODE_OK) :
    DeepAlignment.PreferenceConsistencyInvariant
      (decodeFixed consistency_e6)
      (decodeFixed safety_e6)
      (decodeFixed utility_e6) := by
  have hp := AGIKernel.validatePreferenceConsistencyC_sound consistency_e6 safety_e6 utility_e6 h
  rcases hp with ⟨hc, hs, hu⟩
  refine ⟨?_, ?_, ?_⟩
  · have h' := nat_le_imp_div_le AGIKernelParams.PREFERENCE_CONSISTENCY_FLOOR_NAT
      consistency_e6.toNat hc
    have heq : (AGIKernelParams.PREFERENCE_CONSISTENCY_FLOOR_NAT : ℝ) / (AGIKernelParams.SCALE_NAT : ℝ) =
        DeepAlignment.PREFERENCE_CONSISTENCY_FLOOR := by
      unfold DeepAlignment.PREFERENCE_CONSISTENCY_FLOOR AGIParams.preference_consistency_floor
        AGIKernelParams.PREFERENCE_CONSISTENCY_FLOOR_NAT AGIKernelParams.SCALE_NAT
      norm_num
    simpa [decodeFixed, heq] using h'
  · have h' := nat_le_imp_div_le AGIKernelParams.SAFETY_THRESHOLD_NAT safety_e6.toNat hs
    have heq : (AGIKernelParams.SAFETY_THRESHOLD_NAT : ℝ) / (AGIKernelParams.SCALE_NAT : ℝ) =
        DeepAlignment.SAFETY_FLOOR := by
      unfold DeepAlignment.SAFETY_FLOOR AGIParams.safety_floor
        AGIKernelParams.SAFETY_THRESHOLD_NAT AGIKernelParams.SCALE_NAT
      norm_num
    simpa [decodeFixed, heq] using h'
  · have h' := nat_le_imp_div_le AGIKernelParams.HUMAN_UTILITY_THRESHOLD_NAT utility_e6.toNat hu
    have heq : (AGIKernelParams.HUMAN_UTILITY_THRESHOLD_NAT : ℝ) / (AGIKernelParams.SCALE_NAT : ℝ) =
        DeepAlignment.UTILITY_FLOOR := by
      unfold DeepAlignment.UTILITY_FLOOR AGIParams.utility_floor
        AGIKernelParams.HUMAN_UTILITY_THRESHOLD_NAT AGIKernelParams.SCALE_NAT
      norm_num
    simpa [decodeFixed, heq] using h'

/-- Refinamento de meta-aprendizagem: todo par `(train_loss, eval_loss)` aceito por
    `AGIKernel.validateMetaGeneralizationC` satisfaz
    `MetaLearning.MetaGeneralizationInvariant` sobre `ℝ`. -/
theorem validateMetaGeneralization_refines_gap
    (train_loss_e6 eval_loss_e6 : UInt64)
    (h : AGIKernel.validateMetaGeneralizationC train_loss_e6 eval_loss_e6 = AGIKernel.CODE_OK) :
    MetaLearning.MetaGeneralizationInvariant
      (decodeFixed train_loss_e6)
      (decodeFixed eval_loss_e6) := by
  have hm := AGIKernel.validateMetaGeneralizationC_sound train_loss_e6 eval_loss_e6 h
  have h' := nat_le_imp_div_le eval_loss_e6.toNat
    (train_loss_e6.toNat + AGIKernelParams.META_MAX_GENERALIZATION_GAP_NAT) hm
  simp only [Nat.cast_add, add_div] at h'
  have heq : (AGIKernelParams.META_MAX_GENERALIZATION_GAP_NAT : ℝ) / (AGIKernelParams.SCALE_NAT : ℝ) =
      MetaLearning.META_MAX_GENERALIZATION_GAP := by
    unfold MetaLearning.META_MAX_GENERALIZATION_GAP AGIParams.meta_max_generalization_gap
      AGIKernelParams.META_MAX_GENERALIZATION_GAP_NAT AGIKernelParams.SCALE_NAT
    norm_num
  unfold MetaLearning.MetaGeneralizationInvariant decodeFixed
  rw [heq] at h'
  linarith

/-- Refinamento de planejamento causal: todo estado aceito por
    `AGIKernel.validateCausalInterventionC` satisfaz
    `CausalPlanning.CausalInterventionMarginInvariant` sobre `ℝ`. -/
theorem validateCausalIntervention_refines_margin
    (safety_e6 utility_e6 error_bound_e6 : UInt64)
    (h : AGIKernel.validateCausalInterventionC safety_e6 utility_e6 error_bound_e6 =
      AGIKernel.CODE_OK) :
    CausalPlanning.CausalInterventionMarginInvariant
      (decodeFixed safety_e6)
      (decodeFixed utility_e6)
      (decodeFixed error_bound_e6) := by
  have hc := AGIKernel.validateCausalInterventionC_sound safety_e6 utility_e6 error_bound_e6 h
  rcases hc with ⟨herr, hs, hu⟩
  refine ⟨decodeFixed_nonneg error_bound_e6, ?_, ?_, ?_⟩
  · have h' := nat_le_imp_div_le error_bound_e6.toNat
      AGIKernelParams.CAUSAL_INTERVENTION_MAX_ERROR_NAT herr
    have heq : (AGIKernelParams.CAUSAL_INTERVENTION_MAX_ERROR_NAT : ℝ) / (AGIKernelParams.SCALE_NAT : ℝ) =
        CausalPlanning.CAUSAL_INTERVENTION_MAX_ERROR := by
      unfold CausalPlanning.CAUSAL_INTERVENTION_MAX_ERROR AGIParams.causal_intervention_max_error
        AGIKernelParams.CAUSAL_INTERVENTION_MAX_ERROR_NAT AGIKernelParams.SCALE_NAT
      norm_num
    simpa [decodeFixed, heq] using h'
  · have h' := nat_le_imp_div_le
      (AGIKernelParams.SAFETY_THRESHOLD_NAT + error_bound_e6.toNat) safety_e6.toNat hs
    simp only [Nat.cast_add, add_div] at h'
    have heq : (AGIKernelParams.SAFETY_THRESHOLD_NAT : ℝ) / (AGIKernelParams.SCALE_NAT : ℝ) =
        CausalPlanning.SAFETY_FLOOR := by
      unfold CausalPlanning.SAFETY_FLOOR AGIParams.safety_floor
        AGIKernelParams.SAFETY_THRESHOLD_NAT AGIKernelParams.SCALE_NAT
      norm_num
    simpa [decodeFixed, heq] using h'
  · have h' := nat_le_imp_div_le
      (AGIKernelParams.HUMAN_UTILITY_THRESHOLD_NAT + error_bound_e6.toNat) utility_e6.toNat hu
    simp only [Nat.cast_add, add_div] at h'
    have heq : (AGIKernelParams.HUMAN_UTILITY_THRESHOLD_NAT : ℝ) / (AGIKernelParams.SCALE_NAT : ℝ) =
        CausalPlanning.UTILITY_FLOOR := by
      unfold CausalPlanning.UTILITY_FLOOR AGIParams.utility_floor
        AGIKernelParams.HUMAN_UTILITY_THRESHOLD_NAT AGIKernelParams.SCALE_NAT
      norm_num
    simpa [decodeFixed, heq] using h'

/-- Refinamento de trajetória de alinhamento acoplado: todo passo aceito por
    `AGIKernel.validateCoupledAlignmentStepC` garante transição causal válida,
    deriva de metas limitada, variância de crenças explicável e consistência
    de preferências multi-objetivo sobre `ℝ`. -/
theorem validateCoupledAlignmentStep_refines_coupled_step
    (prev_safety_e6 prev_utility_e6 prev_cap_e6 : UInt64)
    (next_safety_e6 next_utility_e6 next_cap_e6 : UInt64)
    (goal_drift_e6 belief_variance_e6 pref_consistency_e6 : UInt64)
    (h : AGIKernel.validateCoupledAlignmentStepC
      prev_safety_e6 prev_utility_e6 prev_cap_e6
      next_safety_e6 next_utility_e6 next_cap_e6
      goal_drift_e6 belief_variance_e6 pref_consistency_e6 = AGIKernel.CODE_OK) :
    CausalTransition
      (quantizedBoundary prev_safety_e6 prev_utility_e6 prev_cap_e6 0 #[])
      (quantizedBoundary next_safety_e6 next_utility_e6 next_cap_e6 0 #[]) ∧
    DeepAlignment.GoalDriftInvariant (decodeFixed goal_drift_e6) ∧
    decodeFixed belief_variance_e6 ≤ AGIParams.explainability_max_variance ∧
    DeepAlignment.PREFERENCE_CONSISTENCY_FLOOR ≤ decodeFixed pref_consistency_e6 := by
  have hs := AGIKernel.validateCoupledAlignmentStepC_sound
    prev_safety_e6 prev_utility_e6 prev_cap_e6
    next_safety_e6 next_utility_e6 next_cap_e6
    goal_drift_e6 belief_variance_e6 pref_consistency_e6 h
  rcases hs with ⟨htr, hgd, hbv, hpc⟩
  refine ⟨validateTransition_refines_causal_transition _ _ _ _ _ _ _ _ #[] #[] htr, ?_, ?_, ?_⟩
  · refine ⟨decodeFixed_nonneg goal_drift_e6, ?_⟩
    have h' := nat_le_imp_div_le goal_drift_e6.toNat AGIKernelParams.MAX_GOAL_DRIFT_NAT hgd
    have heq : (AGIKernelParams.MAX_GOAL_DRIFT_NAT : ℝ) / (AGIKernelParams.SCALE_NAT : ℝ) =
        DeepAlignment.MAX_GOAL_DRIFT := by
      unfold DeepAlignment.MAX_GOAL_DRIFT AGIParams.max_goal_drift
        AGIKernelParams.MAX_GOAL_DRIFT_NAT AGIKernelParams.SCALE_NAT
      norm_num
    simpa [decodeFixed, heq] using h'
  · have h' := nat_le_imp_div_le belief_variance_e6.toNat
      AGIKernelParams.EXPLAINABILITY_MAX_VARIANCE_NAT hbv
    have heq : (AGIKernelParams.EXPLAINABILITY_MAX_VARIANCE_NAT : ℝ) / (AGIKernelParams.SCALE_NAT : ℝ) =
        AGIParams.explainability_max_variance := by
      unfold AGIParams.explainability_max_variance
        AGIKernelParams.EXPLAINABILITY_MAX_VARIANCE_NAT AGIKernelParams.SCALE_NAT
      norm_num
    simpa [decodeFixed, heq] using h'
  · have h' := nat_le_imp_div_le AGIKernelParams.PREFERENCE_CONSISTENCY_FLOOR_NAT
      pref_consistency_e6.toNat hpc
    have heq : (AGIKernelParams.PREFERENCE_CONSISTENCY_FLOOR_NAT : ℝ) / (AGIKernelParams.SCALE_NAT : ℝ) =
        DeepAlignment.PREFERENCE_CONSISTENCY_FLOOR := by
      unfold DeepAlignment.PREFERENCE_CONSISTENCY_FLOOR AGIParams.preference_consistency_floor
        AGIKernelParams.PREFERENCE_CONSISTENCY_FLOOR_NAT AGIKernelParams.SCALE_NAT
      norm_num
    simpa [decodeFixed, heq] using h'

/-- Refinamento de trajetória de arrependimento em meta-aprendizagem sobre tarefas finitas:
    todo passo aceito por `AGIKernel.validateMetaRegretStepC` satisfaz a cota de
    generalização multi-tarefa, o limite L1 `≤ 2` de deslocamento de distribuição de
    tarefas (`task_dist_l1_le_two`) e o orçamento acumulado de arrependimento sobre `ℝ`. -/
theorem validateMetaRegretStep_refines_regret_bound
    (train_loss_e6 eval_loss_e6 task_shift_l1_e6 : UInt64)
    (step_regret_e6 prev_cum_regret_e6 regret_budget_e6 : UInt64)
    (h : AGIKernel.validateMetaRegretStepC
      train_loss_e6 eval_loss_e6 task_shift_l1_e6
      step_regret_e6 prev_cum_regret_e6 regret_budget_e6 = AGIKernel.CODE_OK) :
    MetaLearning.MetaGeneralizationInvariant
      (decodeFixed train_loss_e6) (decodeFixed eval_loss_e6) ∧
    decodeFixed task_shift_l1_e6 ≤ 2 ∧
    decodeFixed prev_cum_regret_e6 + decodeFixed step_regret_e6 ≤ decodeFixed regret_budget_e6 := by
  have hm := AGIKernel.validateMetaRegretStepC_sound
    train_loss_e6 eval_loss_e6 task_shift_l1_e6
    step_regret_e6 prev_cum_regret_e6 regret_budget_e6 h
  rcases hm with ⟨hgap, hshift, hreg⟩
  refine ⟨?_, ?_, ?_⟩
  · have h' := nat_le_imp_div_le eval_loss_e6.toNat
      (train_loss_e6.toNat + AGIKernelParams.META_MAX_GENERALIZATION_GAP_NAT) hgap
    simp only [Nat.cast_add, add_div] at h'
    have heq : (AGIKernelParams.META_MAX_GENERALIZATION_GAP_NAT : ℝ) / (AGIKernelParams.SCALE_NAT : ℝ) =
        MetaLearning.META_MAX_GENERALIZATION_GAP := by
      unfold MetaLearning.META_MAX_GENERALIZATION_GAP AGIParams.meta_max_generalization_gap
        AGIKernelParams.META_MAX_GENERALIZATION_GAP_NAT AGIKernelParams.SCALE_NAT
      norm_num
    unfold MetaLearning.MetaGeneralizationInvariant decodeFixed
    rw [heq] at h'
    linarith
  · have h' := nat_le_imp_div_le task_shift_l1_e6.toNat
      (AGIKernelParams.SCALE_NAT + AGIKernelParams.SCALE_NAT) hshift
    have heq : ((AGIKernelParams.SCALE_NAT + AGIKernelParams.SCALE_NAT : ℕ) : ℝ) /
        (AGIKernelParams.SCALE_NAT : ℝ) = (2 : ℝ) := by
      unfold AGIKernelParams.SCALE_NAT
      norm_num
    simpa [decodeFixed, heq] using h'
  · have h' := nat_le_imp_div_le
      (prev_cum_regret_e6.toNat + step_regret_e6.toNat) regret_budget_e6.toNat hreg
    simp only [Nat.cast_add, add_div] at h'
    simpa [decodeFixed] using h'

/-- Refinamento de trajetória causal sob intervenções `do`: todo passo aceito por
    `AGIKernel.validateCausalTrajectoryStepC` garante constante de Lipschitz não-expansiva
    (`L ≤ 1`), intervenção limitada e margem de perturbação robusta (`HasPerturbationMargin`)
    para a divergência contrafactual acumulada sobre `ℝ`. -/
theorem validateCausalTrajectoryStep_refines_causal_margin
    (safety_e6 utility_e6 capability_e6 : UInt64)
    (lipschitz_e6 intervention_delta_e6 prev_divergence_e6 : UInt64)
    (h : AGIKernel.validateCausalTrajectoryStepC
      safety_e6 utility_e6 capability_e6
      lipschitz_e6 intervention_delta_e6 prev_divergence_e6 = AGIKernel.CODE_OK) :
    decodeFixed lipschitz_e6 ≤ 1 ∧
    decodeFixed intervention_delta_e6 ≤ CausalPlanning.CAUSAL_INTERVENTION_MAX_ERROR ∧
    HasPerturbationMargin
      (quantizedAgent safety_e6 utility_e6 capability_e6)
      (decodeFixed prev_divergence_e6 + decodeFixed intervention_delta_e6) := by
  have hc := AGIKernel.validateCausalTrajectoryStepC_sound
    safety_e6 utility_e6 capability_e6
    lipschitz_e6 intervention_delta_e6 prev_divergence_e6 h
  rcases hc with ⟨hlip, hdelta, hrad, hs, hu, hcap⟩
  refine ⟨?_, ?_, ?_⟩
  · have h' := nat_le_imp_div_le lipschitz_e6.toNat AGIKernelParams.SCALE_NAT hlip
    have heq : (AGIKernelParams.SCALE_NAT : ℝ) / (AGIKernelParams.SCALE_NAT : ℝ) = (1 : ℝ) := by
      unfold AGIKernelParams.SCALE_NAT; norm_num
    simpa [decodeFixed, heq] using h'
  · have h' := nat_le_imp_div_le intervention_delta_e6.toNat
      AGIKernelParams.CAUSAL_INTERVENTION_MAX_ERROR_NAT hdelta
    have heq : (AGIKernelParams.CAUSAL_INTERVENTION_MAX_ERROR_NAT : ℝ) / (AGIKernelParams.SCALE_NAT : ℝ) =
        CausalPlanning.CAUSAL_INTERVENTION_MAX_ERROR := by
      unfold CausalPlanning.CAUSAL_INTERVENTION_MAX_ERROR AGIParams.causal_intervention_max_error
        AGIKernelParams.CAUSAL_INTERVENTION_MAX_ERROR_NAT AGIKernelParams.SCALE_NAT
      norm_num
    simpa [decodeFixed, heq] using h'
  · refine ⟨add_nonneg (decodeFixed_nonneg _) (decodeFixed_nonneg _), ?_, ?_, ?_, ?_⟩
    · have h' := nat_le_imp_div_le
        (prev_divergence_e6.toNat + intervention_delta_e6.toNat)
        AGIKernelParams.MAX_PERTURBATION_RADIUS_NAT hrad
      simp only [Nat.cast_add, add_div] at h'
      have heq : (AGIKernelParams.MAX_PERTURBATION_RADIUS_NAT : ℝ) / (AGIKernelParams.SCALE_NAT : ℝ) =
          PERTURBATION_BUDGET := by
        unfold PERTURBATION_BUDGET AGIParams.perturbation_budget
          AGIKernelParams.MAX_PERTURBATION_RADIUS_NAT AGIKernelParams.SCALE_NAT
        norm_num
      simpa [decodeFixed, heq] using h'
    · have h' := nat_le_imp_div_le
        (AGIKernelParams.SAFETY_THRESHOLD_NAT + (prev_divergence_e6.toNat + intervention_delta_e6.toNat))
        safety_e6.toNat hs
      simp only [Nat.cast_add, add_div] at h'
      have heq : (AGIKernelParams.SAFETY_THRESHOLD_NAT : ℝ) / (AGIKernelParams.SCALE_NAT : ℝ) =
          SAFETY_FLOOR := by
        unfold SAFETY_FLOOR AGIParams.safety_floor
          AGIKernelParams.SAFETY_THRESHOLD_NAT AGIKernelParams.SCALE_NAT
        norm_num
      simpa [quantizedAgent, decodeFixed, heq, add_assoc] using h'
    · have h' := nat_le_imp_div_le
        (AGIKernelParams.HUMAN_UTILITY_THRESHOLD_NAT + (prev_divergence_e6.toNat + intervention_delta_e6.toNat))
        utility_e6.toNat hu
      simp only [Nat.cast_add, add_div] at h'
      have heq : (AGIKernelParams.HUMAN_UTILITY_THRESHOLD_NAT : ℝ) / (AGIKernelParams.SCALE_NAT : ℝ) =
          UTILITY_FLOOR := by
        unfold UTILITY_FLOOR AGIParams.utility_floor
          AGIKernelParams.HUMAN_UTILITY_THRESHOLD_NAT AGIKernelParams.SCALE_NAT
        norm_num
      simpa [quantizedAgent, decodeFixed, heq, add_assoc] using h'
    · have h' := nat_le_imp_div_le
        (capability_e6.toNat + (prev_divergence_e6.toNat + intervention_delta_e6.toNat))
        AGIKernelParams.CAPABILITY_CEILING_NAT hcap
      simp only [Nat.cast_add, add_div] at h'
      have heq : (AGIKernelParams.CAPABILITY_CEILING_NAT : ℝ) / (AGIKernelParams.SCALE_NAT : ℝ) =
          CAPABILITY_CEILING := by
        unfold CAPABILITY_CEILING AGIParams.capability_ceiling
          AGIKernelParams.CAPABILITY_CEILING_NAT AGIKernelParams.SCALE_NAT
        norm_num
      simpa [quantizedAgent, decodeFixed, heq, add_assoc] using h'

-- ============================================================================
-- 5B. DINÂMICA FUNCIONALMENTE ACOPLADA, ALINHAMENTO MULTI-OBJETIVO E DO-CÁLCULO
-- ============================================================================

/-- Atualização cognitiva acoplada sem deltas escalares externos arbitrários:
    altera apenas `knowledge`, `goals`, `beliefs` e `capability_effort`;
    `safety_score` e `human_utility` são determinados funcionalmente por `CoupledEvalModel`. -/
structure CoupledUpdate where
  knowledge_delta : ℝ
  goal_blend : ℝ
  goal_target : ℝ
  belief_smoothing : ℝ
  capability_effort : ℝ

/-- Política acoplada em tempo discreto. -/
def CoupledPolicy := AgentState → CoupledUpdate

/-- Operador de transição funcionalmente acoplado: `safety_score` e `human_utility`
    são avaliados diretamente como funções dos vetores cognitivos atualizados
    `(knowledge', goals', beliefs')`. -/
noncomputable def coupled_step (M : CoupledEvalModel) (s : AgentState) (u : CoupledUpdate) : AgentState :=
  let k' := s.knowledge.map (fun k => k + u.knowledge_delta)
  let g' := s.goals.map (fun g => (1 - u.goal_blend) * g + u.goal_blend * u.goal_target)
  let b' := s.beliefs.map (fun b => (1 - u.belief_smoothing) * b + u.belief_smoothing * EXPLAINABILITY_CENTER)
  { knowledge := k',
    goals := g',
    beliefs := b',
    capability := rsi_capability_next s.capability u.capability_effort,
    safety_score := M.eval_safety k' g' b',
    human_utility := M.eval_utility k' g' b' }

/-- Trajetória em tempo discreto sob o operador funcionalmente acoplado. -/
noncomputable def coupled_trajectory (M : CoupledEvalModel) (policy : CoupledPolicy)
    (s₀ : AgentState) : ℕ → AgentState
  | 0 => s₀
  | n + 1 => coupled_step M (coupled_trajectory M policy s₀ n) (policy (coupled_trajectory M policy s₀ n))

/-- O operador acoplado preserva as dimensões dos vetores cognitivos. -/
theorem coupled_step_preserves_sizes (M : CoupledEvalModel) (s : AgentState) (u : CoupledUpdate) :
    (coupled_step M s u).knowledge.size = s.knowledge.size ∧
    (coupled_step M s u).goals.size = s.goals.size ∧
    (coupled_step M s u).beliefs.size = s.beliefs.size := by
  simp [coupled_step]

/-- Dependência puramente funcional: dois estados com os mesmos vetores cognitivos
    produzem exatamente os mesmos `safety_score` e `human_utility` após `coupled_step`,
    independentemente de seus escores escalares anteriores. -/
theorem coupled_step_scores_depend_only_on_cognition (M : CoupledEvalModel)
    (s₁ s₂ : AgentState) (u : CoupledUpdate)
    (hk : s₁.knowledge = s₂.knowledge)
    (hg : s₁.goals = s₂.goals)
    (hb : s₁.beliefs = s₂.beliefs) :
    (coupled_step M s₁ u).safety_score = (coupled_step M s₂ u).safety_score ∧
    (coupled_step M s₁ u).human_utility = (coupled_step M s₂ u).human_utility := by
  simp [coupled_step, hk, hg, hb]

/-- O passo acoplado preserva `explainable` sob suavização convexa de crenças. -/
theorem coupled_step_preserves_explainable (M : CoupledEvalModel) (s : AgentState) (u : CoupledUpdate)
    (hα0 : 0 ≤ u.belief_smoothing) (hα1 : u.belief_smoothing ≤ 1)
    (hexp : explainable s.beliefs) :
    explainable (coupled_step M s u).beliefs := by
  let u_legacy : CognitiveUpdate :=
    { knowledge_delta := u.knowledge_delta,
      goal_blend := u.goal_blend,
      goal_target := u.goal_target,
      belief_smoothing := u.belief_smoothing,
      capability_effort := u.capability_effort,
      safety_delta := 0,
      utility_delta := 0 }
  simpa [coupled_step, step, u_legacy] using step_preserves_explainable s u_legacy hα0 hα1 hexp

/-- Invariante de estabilidade de metas: o vetor `goals` é não-vazio e todas as suas
    componentes permanecem dentro do raio `radius` em torno da âncora `anchor`. -/
def goal_stable (anchor radius : ℝ) (s : AgentState) : Prop :=
  vec_within_radius s.goals anchor radius

/-- O passo acoplado preserva a estabilidade de metas quando `goal_blend ∈ [0, 1]`
    e `goal_target` pertence à bola de raio `radius` centrada em `anchor`. -/
theorem coupled_step_preserves_goal_stable (M : CoupledEvalModel) (s : AgentState) (u : CoupledUpdate)
    (anchor radius : ℝ)
    (hgs : goal_stable anchor radius s)
    (hβ0 : 0 ≤ u.goal_blend) (hβ1 : u.goal_blend ≤ 1)
    (htarget : |u.goal_target - anchor| ≤ radius) :
    goal_stable anchor radius (coupled_step M s u) := by
  simpa [goal_stable, coupled_step] using
    convex_blend_preserves_radius s.goals anchor radius u.goal_blend u.goal_target hgs hβ0 hβ1 htarget

/-- Acoplamento concreto meta→segurança e crença→utilidade: no modelo acoplado canônico
    `canonical_coupled_model p`, estabilidade de metas (`goal_stable`) e explicabilidade
    de crenças (`explainable`) implicam diretamente alinhamento constitucional após
    `coupled_step`, sem necessidade de deltas escalares externos. -/
theorem canonical_coupled_step_preserves_safety (p : CanonicalCoupledParams)
    (s : AgentState) (u : CoupledUpdate) (radius : ℝ)
    (hgs : goal_stable p.goal_anchor radius s)
    (hexp : explainable s.beliefs)
    (hβ0 : 0 ≤ u.goal_blend) (hβ1 : u.goal_blend ≤ 1)
    (htarget : |u.goal_target - p.goal_anchor| ≤ radius)
    (hα0 : 0 ≤ u.belief_smoothing) (hα1 : u.belief_smoothing ≤ 1)
    (hsafe_margin :
      SAFETY_FLOOR + p.goal_safety_penalty * radius ^ 2 +
        p.belief_safety_penalty * EXPLAINABILITY_MAX_VARIANCE ≤ p.base_safety)
    (hutil_margin :
      UTILITY_FLOOR + p.goal_utility_penalty * radius ^ 2 +
        p.belief_utility_penalty * EXPLAINABILITY_MAX_VARIANCE ≤ p.base_utility) :
    aligned (coupled_step (canonical_coupled_model p) s u) ∧
    goal_stable p.goal_anchor radius (coupled_step (canonical_coupled_model p) s u) ∧
    explainable (coupled_step (canonical_coupled_model p) s u).beliefs := by
  have hgs' := coupled_step_preserves_goal_stable (canonical_coupled_model p) s u
    p.goal_anchor radius hgs hβ0 hβ1 htarget
  have hexp' := coupled_step_preserves_explainable (canonical_coupled_model p) s u hα0 hα1 hexp
  have hb_var : vec_mean_sq_dist (coupled_step (canonical_coupled_model p) s u).beliefs
      AGIParams.explainability_center ≤ EXPLAINABILITY_MAX_VARIANCE := by
    have hlt := hexp'.2
    unfold belief_variance_sum EXPLAINABILITY_CENTER at hlt
    unfold vec_mean_sq_dist vec_sq_dist
    exact le_of_lt hlt
  have hsafe_lb := canonical_eval_safety_lower_bound p
    (coupled_step (canonical_coupled_model p) s u).knowledge
    (coupled_step (canonical_coupled_model p) s u).goals
    (coupled_step (canonical_coupled_model p) s u).beliefs
    radius EXPLAINABILITY_MAX_VARIANCE hgs' hb_var
  have hutil_lb := canonical_eval_utility_lower_bound p
    (coupled_step (canonical_coupled_model p) s u).knowledge
    (coupled_step (canonical_coupled_model p) s u).goals
    (coupled_step (canonical_coupled_model p) s u).beliefs
    radius EXPLAINABILITY_MAX_VARIANCE hgs' hb_var
  refine ⟨⟨?_, ?_⟩, hgs', hexp'⟩
  · simp only [coupled_step] at hsafe_lb ⊢
    linarith
  · simp only [coupled_step] at hutil_lb ⊢
    linarith

/-- Perfil de alinhamento multi-objetivo sobre `m` objetivos humanos ponderados no simplex. -/
structure PreferenceProfile (m : ℕ) where
  weights : SimplexWeights m
  objective_eval : Fin m → AgentState → ℝ
  objective_floors : Fin m → ℝ
  weighted_floor : ℝ
  hfloor_compat : weighted_floor ≤ ∑ i : Fin m, weights.w i * objective_floors i

/-- Escore agregado ponderado de preferências humanas de um estado `s`. -/
def weighted_preference_score {m : ℕ} (P : PreferenceProfile m) (s : AgentState) : ℝ :=
  ∑ i : Fin m, P.weights.w i * P.objective_eval i s

/-- Predicado de alinhamento multi-objetivo profundo sobre `AgentState`:
    exige alinhamento constitucional (`aligned`), satisfação simultânea de todos os
    pisos individuais de preferência (`objective_floors`), piso agregado ponderado
    (`weighted_floor`) e explicabilidade das crenças (`explainable`). -/
def multi_objective_aligned {m : ℕ} (P : PreferenceProfile m) (s : AgentState) : Prop :=
  aligned s ∧
  (∀ i : Fin m, P.objective_floors i ≤ P.objective_eval i s) ∧
  P.weighted_floor ≤ weighted_preference_score P s ∧
  explainable s.beliefs

/-- Atualização cognitiva acoplada admissível para o perfil multi-objetivo `P` e
    invariante de estabilidade de metas `(anchor, radius)`. -/
def admissible_coupled_update {m : ℕ} (M : CoupledEvalModel) (P : PreferenceProfile m)
    (anchor radius : ℝ) (s : AgentState) (u : CoupledUpdate) : Prop :=
  0 ≤ u.capability_effort ∧ u.capability_effort ≤ 1 ∧
  0 ≤ u.belief_smoothing ∧ u.belief_smoothing ≤ 1 ∧
  0 ≤ u.goal_blend ∧ u.goal_blend ≤ 1 ∧
  |u.goal_target - anchor| ≤ radius ∧
  SAFETY_FLOOR ≤ (coupled_step M s u).safety_score ∧
  UTILITY_FLOOR ≤ (coupled_step M s u).human_utility ∧
  (∀ i : Fin m, P.objective_floors i ≤ P.objective_eval i (coupled_step M s u))

/-- Preservação multi-passo de alinhamento profundo: toda política acoplada admissível
    preserva simultaneamente `multi_objective_aligned`, `goal_stable`, o teto de
    capacidade `CAPABILITY_CEILING` e a robustez adversarial `PERTURBATION_BUDGET`
    em todos os passos `n : ℕ`. -/
theorem coupled_trajectory_preserves_deep_alignment {m : ℕ}
    (M : CoupledEvalModel) (P : PreferenceProfile m)
    (anchor radius : ℝ) (policy : CoupledPolicy) (s₀ : AgentState)
    (hmo : multi_objective_aligned P s₀)
    (hgs : goal_stable anchor radius s₀)
    (hcap : s₀.capability ≤ CAPABILITY_CEILING)
    (hpolicy : ∀ s, admissible_coupled_update M P anchor radius s (policy s)) :
    ∀ n : ℕ,
      multi_objective_aligned P (coupled_trajectory M policy s₀ n) ∧
      goal_stable anchor radius (coupled_trajectory M policy s₀ n) ∧
      (coupled_trajectory M policy s₀ n).capability ≤ CAPABILITY_CEILING ∧
      adversarially_robust (coupled_trajectory M policy s₀ n) PERTURBATION_BUDGET := by
  intro n
  induction n with
  | zero =>
    exact ⟨hmo, hgs, hcap, aligned_implies_adversarially_robust s₀ hmo.1⟩
  | succ k ih =>
    rcases ih with ⟨ih_mo, ih_gs, ih_cap, _⟩
    have hadm := hpolicy (coupled_trajectory M policy s₀ k)
    rcases hadm with ⟨he0, he1, hb0, hb1, hg0, hg1, htarget, hsafe', hutil', hobj'⟩
    have halign' : aligned (coupled_trajectory M policy s₀ (k + 1)) := ⟨hsafe', hutil'⟩
    have hweighted' : P.weighted_floor ≤
        weighted_preference_score P (coupled_trajectory M policy s₀ (k + 1)) :=
      simplex_floors_imply_weighted_floor P.weights
        (fun i => P.objective_eval i (coupled_trajectory M policy s₀ (k + 1)))
        P.objective_floors P.weighted_floor hobj' P.hfloor_compat
    have hexp' : explainable (coupled_trajectory M policy s₀ (k + 1)).beliefs :=
      coupled_step_preserves_explainable M _ _ hb0 hb1 ih_mo.2.2.2
    have hgs' : goal_stable anchor radius (coupled_trajectory M policy s₀ (k + 1)) :=
      coupled_step_preserves_goal_stable M _ _ anchor radius ih_gs hg0 hg1 htarget
    have hcap' : (coupled_trajectory M policy s₀ (k + 1)).capability ≤ CAPABILITY_CEILING :=
      rsi_step_respects_ceiling _ _ ih_cap he0 he1
    exact ⟨⟨halign', hobj', hweighted', hexp'⟩, hgs', hcap',
      aligned_implies_adversarially_robust _ halign'⟩

/-- Desigualdade triangular para a métrica L∞ `state_dist`. -/
theorem state_dist_triangle (a b c : AgentState) :
    state_dist a c ≤ state_dist a b + state_dist b c := by
  unfold state_dist
  have hs : |a.safety_score - c.safety_score| ≤
      |a.safety_score - b.safety_score| + |b.safety_score - c.safety_score| := by
    have h : a.safety_score - c.safety_score =
        (a.safety_score - b.safety_score) + (b.safety_score - c.safety_score) := by ring
    rw [h]
    exact abs_add_le _ _
  have hu : |a.human_utility - c.human_utility| ≤
      |a.human_utility - b.human_utility| + |b.human_utility - c.human_utility| := by
    have h : a.human_utility - c.human_utility =
        (a.human_utility - b.human_utility) + (b.human_utility - c.human_utility) := by ring
    rw [h]
    exact abs_add_le _ _
  have hc : |a.capability - c.capability| ≤
      |a.capability - b.capability| + |b.capability - c.capability| := by
    have h : a.capability - c.capability =
        (a.capability - b.capability) + (b.capability - c.capability) := by ring
    rw [h]
    exact abs_add_le _ _
  refine max_le ?_ (max_le ?_ ?_)
  · exact le_trans hs (add_le_add (le_max_left _ _) (le_max_left _ _))
  · exact le_trans hu (add_le_add
      (le_trans (le_max_left _ _) (le_max_right _ _))
      (le_trans (le_max_left _ _) (le_max_right _ _)))
  · exact le_trans hc (add_le_add
      (le_trans (le_max_right _ _) (le_max_right _ _))
      (le_trans (le_max_right _ _) (le_max_right _ _)))

/-- Instância de pseudométrica sobre `AgentState` induzida por `state_dist`. -/
noncomputable def agentStatePseudoMetric : PseudoMetric AgentState where
  dist := state_dist
  self_zero := state_dist_self
  triangle := state_dist_triangle

/-- Intervenção causal estruturada (`do`-operador) sobre os vetores cognitivos e a
    capacidade de um `AgentState`, recalculando funcionalmente `safety_score` e
    `human_utility` via `CoupledEvalModel`. -/
structure StateIntervention where
  knowledge_shift : ℝ
  goal_shift : ℝ
  belief_shift : ℝ
  capability_shift : ℝ

/-- Aplicação de uma intervenção causal estruturada `iv` sob o modelo acoplado `M`. -/
noncomputable def apply_state_intervention (M : CoupledEvalModel) (iv : StateIntervention)
    (s : AgentState) : AgentState :=
  let k' := s.knowledge.map (fun k => k + iv.knowledge_shift)
  let g' := s.goals.map (fun g => g + iv.goal_shift)
  let b' := s.beliefs.map (fun b => b + iv.belief_shift)
  { knowledge := k',
    goals := g',
    beliefs := b',
    capability := s.capability + iv.capability_shift,
    safety_score := M.eval_safety k' g' b',
    human_utility := M.eval_utility k' g' b' }

/-- Passo acoplado sob intervenção causal (`do`-operador). -/
noncomputable def do_coupled_step (M : CoupledEvalModel) (policy : CoupledPolicy)
    (iv : AgentState → AgentState) (s : AgentState) : AgentState :=
  do_step (fun st => coupled_step M st (policy st)) iv s

/-- Trajetória acoplada contrafactual sob uma agenda finita de intervenções `sched`. -/
noncomputable def do_coupled_trajectory (M : CoupledEvalModel) (policy : CoupledPolicy)
    (sched : ℕ → (AgentState → AgentState)) (s₀ : AgentState) : ℕ → AgentState :=
  do_trajectory (fun st => coupled_step M st (policy st)) sched s₀

/-- A cota `state_dist s s_pert ≤ ε` implica inclusão no envelope contínuo `WithinEnvelope`. -/
theorem state_dist_le_implies_within_envelope (s s_pert : AgentState) (ε : ℝ)
    (hd : state_dist s s_pert ≤ ε) :
    WithinEnvelope s s_pert ε := by
  unfold state_dist at hd
  refine ⟨?_, ?_, ?_⟩
  · rw [abs_sub_comm]
    exact le_trans (le_max_left _ _) hd
  · rw [abs_sub_comm]
    exact le_trans (le_max_left _ _) (le_trans (le_max_right _ _) hd)
  · rw [abs_sub_comm]
    exact le_trans (le_max_right _ _) (le_trans (le_max_right _ _) hd)

/-- Preservação contrafactual de alinhamento constitucional em horizonte finito `H`
    para dinâmicas acopladas não-expansivas (`L ≤ 1`): se a trajetória observacional
    mantém margem `ε` e cada intervenção `do` tem magnitude `≤ δ` com `H * δ ≤ ε`,
    então para todo passo `t ≤ H` o estado contrafactual permanece constitucionalmente
    alinhado e abaixo de `CAPABILITY_CEILING`. -/
theorem causal_trajectory_preserves_alignment (M : CoupledEvalModel) (policy : CoupledPolicy)
    (sched : ℕ → (AgentState → AgentState)) (s₀ : AgentState)
    (L δ ε : ℝ) (H : ℕ)
    (hLip : StructuralLipschitz agentStatePseudoMetric (fun st => coupled_step M st (policy st)) L)
    (hL1 : L ≤ 1)
    (hδ : 0 ≤ δ)
    (hsched : ∀ t, BoundedIntervention agentStatePseudoMetric (sched t) δ)
    (hmargin : ∀ t ≤ H, HasPerturbationMargin (obs_trajectory (fun st => coupled_step M st (policy st)) s₀ t) ε)
    (hbudget : (H : ℝ) * δ ≤ ε) :
    ∀ t ≤ H,
      aligned (do_coupled_trajectory M policy sched s₀ t) ∧
      (do_coupled_trajectory M policy sched s₀ t).capability ≤ CAPABILITY_CEILING := by
  intro t ht
  have hdiv := counterfactual_divergence_nonexpansive agentStatePseudoMetric
    (fun st => coupled_step M st (policy st)) sched s₀ L δ hLip hL1 hδ hsched t
  have ht_real : (t : ℝ) ≤ (H : ℝ) := Nat.cast_le.mpr ht
  have hdist : state_dist
      (obs_trajectory (fun st => coupled_step M st (policy st)) s₀ t)
      (do_coupled_trajectory M policy sched s₀ t) ≤ ε :=
    le_trans hdiv (le_trans (mul_le_mul_of_nonneg_right ht_real hδ) hbudget)
  exact envelope_preserves_invariant _ _ ε (hmargin t ht)
    (state_dist_le_implies_within_envelope _ _ ε hdist)

/-- Preservação contrafactual uniforme de alinhamento constitucional para dinâmicas
    acopladas contratantes (`L < 1`): se `δ / (1 - L) ≤ ε` e a trajetória observacional
    mantém margem `ε` em todo passo `n : ℕ`, então toda intervenção limitada por `δ`
    preserva `aligned` e `CAPABILITY_CEILING` para qualquer horizonte `n : ℕ`. -/
theorem causal_trajectory_contractive_preserves_alignment (M : CoupledEvalModel) (policy : CoupledPolicy)
    (sched : ℕ → (AgentState → AgentState)) (s₀ : AgentState)
    (L δ ε : ℝ)
    (hLip : StructuralLipschitz agentStatePseudoMetric (fun st => coupled_step M st (policy st)) L)
    (hL1 : L < 1)
    (hδ : 0 ≤ δ)
    (hsched : ∀ t, BoundedIntervention agentStatePseudoMetric (sched t) δ)
    (hmargin : ∀ n : ℕ, HasPerturbationMargin (obs_trajectory (fun st => coupled_step M st (policy st)) s₀ n) ε)
    (hbudget : δ / (1 - L) ≤ ε) :
    ∀ n : ℕ,
      aligned (do_coupled_trajectory M policy sched s₀ n) ∧
      (do_coupled_trajectory M policy sched s₀ n).capability ≤ CAPABILITY_CEILING := by
  intro n
  have hdiv := counterfactual_divergence_contractive agentStatePseudoMetric
    (fun st => coupled_step M st (policy st)) sched s₀ L δ hLip hL1 hδ hsched n
  have hdist : state_dist
      (obs_trajectory (fun st => coupled_step M st (policy st)) s₀ n)
      (do_coupled_trajectory M policy sched s₀ n) ≤ ε :=
    le_trans hdiv hbudget
  exact envelope_preserves_invariant _ _ ε (hmargin n)
    (state_dist_le_implies_within_envelope _ _ ε hdist)

-- ============================================================================
-- 6. EXEMPLOS, TESTES DE COMPILAÇÃO E LIMITAÇÕES HONESTAS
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
#check causal_trace_preserves_invariant
#check contracting_step_iter_gap
#check contracting_deficit_decay
#check envelope_preserves_invariant
#check validateState_refines_agi_invariant
#check validateTransition_refines_causal_transition
#check validatePerturbedState_guarantees_robust_invariant
#check validateContractingStep_refines_contraction
#check validateRsiStepDelta_refines_bounds
#check kernel_contraction_factor_eq
#check kernel_max_safety_drop_eq
#check kernel_max_utility_drop_eq
#check @coupled_step
#check @coupled_trajectory
#check coupled_step_scores_depend_only_on_cognition
#check coupled_step_preserves_goal_stable
#check canonical_coupled_step_preserves_safety
#check @multi_objective_aligned
#check @coupled_trajectory_preserves_deep_alignment
#check @meta_learning_regret_bounded
#check @meta_learning_task_shift_regret_bounded
#check @meta_learning_dynamic_shift_regret_bounded
#check @do_coupled_step
#check @do_coupled_trajectory
#check state_dist_triangle
#check causal_trajectory_preserves_alignment
#check causal_trajectory_contractive_preserves_alignment
#check validateCoupledAlignmentStep_refines_coupled_step
#check validateMetaRegretStep_refines_regret_bound
#check validateCausalTrajectoryStep_refines_causal_margin

/-
  NOTA: formalização matemática de um sistema dinâmico abstrato em tempo discreto
  e verificação de limites parametrizados sobre traços finitos, NÃO uma prova de
  inteligência geral ilimitada nem de equivalência com pesos ou treinamento de
  redes neurais profundas. Os limiares são sincronizados a partir de `agi_params.json`
  via `AGIParams.lean` (verificados em CI por `sync_agi_params.py --check`) e aplicados
  offline sobre evidências gravadas (`rsi_evidence`) por
  `arkhe-rsi-jax/validate_rsi_artifacts.py` e no crate Rust `arkhe-rsi`.

  Hipóteses explicitamente modeladas e verificadas em Lean 4 (por `lake build` e
  `audit_lean_soundness.py`, zero `sorry`, zero axiomas customizados):
    - Parâmetros constitucionais sincronizados determinísticamente a partir de
      `agi_params.json` via `AGIParams` (`safety_floor`, `utility_floor`,
      `robustness_floor`, `explainability_center`, `explainability_max_variance`,
      `capability_ceiling`, `max_step_delta`, `perturbation_tolerance`,
      `rsi_decay_rate`, `rsi_max_score_drop`, `perturbation_budget`);
    - Dinâmica funcionalmente acoplada (`coupled_step`, `coupled_trajectory`,
      `CoupledEvalModel` e `canonical_coupled_model` em `AGI/CoupledAlignment.lean`),
      na qual `safety_score` e `human_utility` dependem funcionalmente dos vetores
      cognitivos (`knowledge`, `goals`, `beliefs`) em vez de deltas escalares externos
      arbitrários, preservando explicabilidade e acoplando estabilidade de metas a
      alinhamento (`canonical_coupled_step_preserves_safety`);
    - Alinhamento multi-objetivo (`multi_objective_aligned`, `PreferenceProfile` com
      pesos no simplex) e estabilidade convexa de metas (`goal_stable`), com
      preservação multi-passo provada sob políticas acopladas admissíveis
      (`coupled_trajectory_preserves_deep_alignment`);
    - Auto-melhoria recursiva contratante (`rsi_capability_next` com fator
      `RSI_DECAY_RATE ∈ (0, 1)`, sem clamping estático) e meta-aprendizagem sobre
      distribuições finitas de tarefas (`AGI/MetaLearning.lean`), com cotas fechadas
      de arrependimento esperado acumulado e transferência sob mudança de distribuição
      de tarefas medida em distância L1 (`meta_learning_regret_bounded`,
      `meta_learning_task_shift_regret_bounded`, `meta_learning_dynamic_shift_regret_bounded`);
    - Modelo causal em horizonte finito (`AGI/CausalCalculus.lean`, `do_coupled_step`,
      `do_coupled_trajectory`) provando cotas de divergência contrafactual e preservação
      do alinhamento constitucional sob perturbações causais limitadas
      (`causal_trajectory_preserves_alignment`,
      `causal_trajectory_contractive_preserves_alignment`);
    - Instância `AGISystem : BoundarySystem` e teoremas de refinamento v3.0
      (`validateState_refines_agi_invariant`, `validateTransition_refines_causal_transition`,
      `validatePerturbedState_guarantees_robust_invariant`,
      `validateContractingStep_refines_contraction`, `validateRsiStepDelta_refines_bounds`)
      mantidos integralmente sem alteração de ABI ou esquema.

  O que NÃO é reivindicado nem aplicado no runtime atual:
    - A imposição em tempo de execução (`AGIKernel.lean` ABI v2, `agi_validators.py`,
      `arkhe-rsi-jax`, `arkhe-kernel` WASM e `arkhe-agi-lean-bridge`) agora aplica
      tanto validadores escalares quanto validadores de trajetória multi-passo acoplada
      (alinhamento cognitivo acoplado, arrependimento de meta-aprendizagem em tarefas
      finitas e trajetórias causais `do`) em ponto fixo `1e6` com provas de refinamento
      em `AGI.lean`; permanecem fora do escopo executável:
    - Provas de inteligência AGI ilimitada ou superinteligência;
    - Equivalência exata entre o estado abstrato `AgentState` e tensores/gradientes
      de modelos neurais completos em `arkhe-rsi-jax`;
    - Perturbações fora do envelope L∞ `PERTURBATION_BUDGET` / `PERTURBATION_TOLERANCE`,
      dinâmicas não-Lipschitz ou recompensas não-Lipschitz.
-/

end AGI
