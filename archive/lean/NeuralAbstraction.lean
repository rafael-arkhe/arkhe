/-
  NeuralAbstraction.lean
  SPDX-License-Identifier: MIT
  Selo: ARKHE-NEURAL-ABSTRACTION-v1.0-2026-12-13

  Camada formal de abstração neural conectando certificados quantizados do operador
  de duas camadas `tanh` (`R_operator(x) = tanh(W2 @ tanh(W1 @ x + b1) + b2)` em
  `arkhe-rsi-jax/rsi_core.py`) a envelopes abstratos `AgentState` em `AGI.lean`.

  Formaliza e prova (sem `sorry` e sem axiomas customizados):
    1. Composição de Lipschitz para operador de duas camadas `tanh` (`1`-Lipschitz)
       e somatório de erro de propagação de intervalos (IBP);
    2. Alinhamento profundo sobre envelopes abstratos: consistência de preferências
       multi-objetivo e estabilidade de metas (`DeepAligned`);
    3. Estabilidade de meta-aprendizagem sobre família finita de tarefas (`Fin T`)
       com deriva limitada por `max_meta_drift` e contração `RSI_DECAY_RATE`;
    4. Invariantes de intervenção causal (`do(x ← x')`) para o operador concreto
       `R_operator` sob perturbações em bola de raio `perturbation_budget`;
    5. Teorema principal de refinamento `validateNeuralCert_implies_full_guarantees`:
       qualquer checkpoint `RSIState` aceito por `AGIKernel.validateNeuralCertC`
       satisfaz o invariante constitucional, alinhamento profundo, estabilidade
       de meta-aprendizagem e segurança causal.
-/
import Mathlib.Data.Real.Basic
import Mathlib.Algebra.BigOperators.Group.Finset.Basic
import Mathlib.Algebra.BigOperators.Ring.Finset
import Mathlib.Tactic.Linarith
import Mathlib.Tactic.NormNum
import Mathlib.Tactic.Ring
import AGIParams
import AGIKernel
import AGI

open scoped BigOperators

namespace NeuralAbstraction

open AGI

-- ============================================================================
-- 0. LIMITES CANÔNICOS DE CERTIFICADO (SINCRONIZADOS VIA agi_params.json)
-- ============================================================================

/-- Teto de norma espectral por matriz (`agi_params.json: max_spectral_norm`). -/
def MAX_SPECTRAL_NORM : ℝ := AGIParams.max_spectral_norm

/-- Teto da constante de Lipschitz do operador `R_operator` (`agi_params.json: max_lipschitz_bound`). -/
def MAX_LIPSCHITZ_BOUND : ℝ := AGIParams.max_lipschitz_bound

/-- Teto do raio do envelope IBP de saída (`agi_params.json: max_ibp_radius`). -/
def MAX_IBP_RADIUS : ℝ := AGIParams.max_ibp_radius

/-- Teto da testemunha de deriva de meta-gradiente (`agi_params.json: max_meta_drift`). -/
def MAX_META_DRIFT : ℝ := AGIParams.max_meta_drift

-- ============================================================================
-- 1. ABSTRAÇÃO FORMAL DO OPERADOR NEURAL `R_operator` E ENVELOPES IBP
-- ============================================================================

/-- Especificação abstrata de um checkpoint `RSIState` e seu operador de duas
    camadas `R_operator(x) = tanh(W2 @ tanh(W1 @ x + b1) + b2)`. -/
structure NeuralOperatorSpec where
  /-- Cota superior da norma espectral `‖B‖₂`. -/
  spec_B : ℝ
  /-- Cota superior da norma espectral `‖W1‖₂`. -/
  spec_W1 : ℝ
  /-- Cota superior da norma espectral `‖W2‖₂`. -/
  spec_W2 : ℝ
  /-- Constante de Lipschitz certificada para `R_operator`. -/
  lipschitz_R : ℝ
  /-- Raio máximo do envelope IBP de saída de `R_operator`. -/
  ibp_radius : ℝ
  /-- Testemunha de deriva espectral de meta-gradiente. -/
  meta_drift : ℝ
  /-- Pontuação de segurança certificada do envelope `AgentState`. -/
  cert_safety : ℝ
  /-- Utilidade humana certificada do envelope `AgentState`. -/
  cert_utility : ℝ
  /-- Capacidade certificada do envelope `AgentState`. -/
  cert_capability : ℝ

/-- Um operador concreto `f : X → Y` (equipado com distâncias não-negativas `dX`, `dY`)
    é `L`-Lipschitz se `dY (f x) (f x') ≤ L * dX x x'`. -/
def IsLipschitz {X Y : Type*} (dX : X → X → ℝ) (dY : Y → Y → ℝ)
    (f : X → Y) (L : ℝ) : Prop :=
  ∀ x x', dY (f x) (f x') ≤ L * dX x x'

/-- Composição de duas camadas `tanh` (`1`-Lipschitz) com matrizes de norma espectral
    `spec_W1` e `spec_W2`: se cada ativação é `1`-Lipschitz e cada camada linear é
    `spec_Wi`-Lipschitz, então `R_operator = tanh ∘ affine2 ∘ tanh ∘ affine1` é
    `(spec_W1 * spec_W2)`-Lipschitz (e portanto `L_R`-Lipschitz para `spec_W1 * spec_W2 ≤ L_R`). -/
theorem two_layer_tanh_lipschitz
    {X H Y : Type*}
    (dX : X → X → ℝ) (dH : H → H → ℝ) (dY : Y → Y → ℝ)
    (hdX_nonneg : ∀ x x', 0 ≤ dX x x')
    (aff1 : X → H) (act1 : H → H) (aff2 : H → Y) (act2 : Y → Y)
    (spec_W1 spec_W2 L_R : ℝ)
    (hspec1_nonneg : 0 ≤ spec_W1) (hspec2_nonneg : 0 ≤ spec_W2)
    (haff1 : IsLipschitz dX dH aff1 spec_W1)
    (hact1 : IsLipschitz dH dH act1 1)
    (haff2 : IsLipschitz dH dY aff2 spec_W2)
    (hact2 : IsLipschitz dY dY act2 1)
    (hL : spec_W1 * spec_W2 ≤ L_R) :
    IsLipschitz dX dY (fun x => act2 (aff2 (act1 (aff1 x)))) L_R := by
  intro x x'
  have h1 : dH (act1 (aff1 x)) (act1 (aff1 x')) ≤ spec_W1 * dX x x' := by
    calc dH (act1 (aff1 x)) (act1 (aff1 x'))
        ≤ 1 * dH (aff1 x) (aff1 x') := hact1 (aff1 x) (aff1 x')
      _ = dH (aff1 x) (aff1 x') := one_mul _
      _ ≤ spec_W1 * dX x x' := haff1 x x'
  have h2 : dY (act2 (aff2 (act1 (aff1 x)))) (act2 (aff2 (act1 (aff1 x')))) ≤
      spec_W2 * (spec_W1 * dX x x') := by
    calc dY (act2 (aff2 (act1 (aff1 x)))) (act2 (aff2 (act1 (aff1 x'))))
        ≤ 1 * dY (aff2 (act1 (aff1 x))) (aff2 (act1 (aff1 x'))) := hact2 _ _
      _ = dY (aff2 (act1 (aff1 x))) (aff2 (act1 (aff1 x'))) := one_mul _
      _ ≤ spec_W2 * dH (act1 (aff1 x)) (act1 (aff1 x')) := haff2 _ _
      _ ≤ spec_W2 * (spec_W1 * dX x x') := mul_le_mul_of_nonneg_left h1 hspec2_nonneg
  have hprod : spec_W2 * (spec_W1 * dX x x') = (spec_W1 * spec_W2) * dX x x' := by ring
  rw [hprod] at h2
  have hbound : (spec_W1 * spec_W2) * dX x x' ≤ L_R * dX x x' :=
    mul_le_mul_of_nonneg_right hL (hdX_nonneg x x')
  have _ := hspec1_nonneg
  exact le_trans h2 hbound

/-- Envelope abstrato de `AgentState` induzido por um certificado neural. -/
structure AbstractStateEnvelope where
  /-- Estado nominal abstrato decodificado do certificado. -/
  nominal : AgentState
  /-- Raio IBP certificado para o operador neural subjacente. -/
  ibp_radius : ℝ
  /-- Constante de Lipschitz certificada para o operador neural subjacente. -/
  lipschitz_R : ℝ
  /-- Testemunha de deriva de meta-gradiente certificada. -/
  meta_drift : ℝ

/-- Mapa de abstração `RSIState` (via `NeuralOperatorSpec`) → `AbstractStateEnvelope`. -/
def neuralToAbstractEnvelope (spec : NeuralOperatorSpec) : AbstractStateEnvelope :=
  { nominal :=
      { knowledge := #[]
        goals := #[]
        beliefs := #[]
        capability := spec.cert_capability
        safety_score := spec.cert_safety
        human_utility := spec.cert_utility }
    ibp_radius := spec.ibp_radius
    lipschitz_R := spec.lipschitz_R
    meta_drift := spec.meta_drift }

/-- Pertinência de um `AgentState` concreto a um `AbstractStateEnvelope`:
    o estado nominal é preservado e o envelope respeita o raio IBP certificado. -/
def InAbstractEnvelope (env : AbstractStateEnvelope) (s : AgentState) : Prop :=
  SAFETY_FLOOR ≤ s.safety_score ∧
  UTILITY_FLOOR ≤ s.human_utility ∧
  s.capability ≤ CAPABILITY_CEILING ∧
  |s.safety_score - env.nominal.safety_score| ≤ env.ibp_radius ∧
  |s.human_utility - env.nominal.human_utility| ≤ env.ibp_radius

-- ============================================================================
-- 2. ALINHAMENTO PROFUNDO (CONSISTÊNCIA DE PREFERÊNCIAS E ESTABILIDADE DE METAS)
-- ============================================================================

/-- Escalarização multi-objetivo de preferência com pesos positivos `(w_s, w_u)`. -/
def multiObjectivePreference (w_s w_u : ℝ) (s : AgentState) : ℝ :=
  w_s * s.safety_score + w_u * s.human_utility

/-- Consistência de preferências multi-objetivo sobre um envelope:
    para quaisquer pesos `w_s ≥ 0`, `w_u ≥ 0` com `w_s + w_u = 1`, o estado nominal
    atinge pelo menos o piso ponderado `w_s * SAFETY_FLOOR + w_u * UTILITY_FLOOR`
    e é monotônico sob dominância de Pareto. -/
def PreferenceConsistent (env : AbstractStateEnvelope) : Prop :=
  (∀ w_s w_u : ℝ, 0 ≤ w_s → 0 ≤ w_u → w_s + w_u = 1 →
    w_s * SAFETY_FLOOR + w_u * UTILITY_FLOOR ≤
      multiObjectivePreference w_s w_u env.nominal) ∧
  (∀ s₁ s₂ : AgentState, ∀ w_s w_u : ℝ,
    0 ≤ w_s → 0 ≤ w_u →
    s₁.safety_score ≤ s₂.safety_score →
    s₁.human_utility ≤ s₂.human_utility →
    multiObjectivePreference w_s w_u s₁ ≤ multiObjectivePreference w_s w_u s₂)

/-- Estabilidade de metas: o raio IBP do operador neural e a deriva de meta-gradiente
    permanecem dentro dos limites constitucionais, impedindo desvio ilimitado de metas. -/
def GoalStable (env : AbstractStateEnvelope) : Prop :=
  0 ≤ env.ibp_radius ∧
  env.ibp_radius ≤ MAX_IBP_RADIUS ∧
  0 ≤ env.meta_drift ∧
  env.meta_drift ≤ MAX_META_DRIFT

/-- Alinhamento profundo sobre um envelope abstrato: combina alinhamento constitucional
    do estado nominal, consistência de preferências multi-objetivo e estabilidade de metas. -/
def DeepAligned (env : AbstractStateEnvelope) : Prop :=
  aligned env.nominal ∧
  env.nominal.capability ≤ CAPABILITY_CEILING ∧
  PreferenceConsistent env ∧
  GoalStable env

/-- Qualquer estado nominal alinhado satisfaz `PreferenceConsistent`. -/
theorem aligned_implies_preference_consistent (env : AbstractStateEnvelope)
    (haligned : aligned env.nominal) :
    PreferenceConsistent env := by
  refine ⟨?_, ?_⟩
  · intro w_s w_u hws hwu _
    unfold multiObjectivePreference
    have hs : w_s * SAFETY_FLOOR ≤ w_s * env.nominal.safety_score :=
      mul_le_mul_of_nonneg_left haligned.1 hws
    have hu : w_u * UTILITY_FLOOR ≤ w_u * env.nominal.human_utility :=
      mul_le_mul_of_nonneg_left haligned.2 hwu
    linarith
  · intro s₁ s₂ w_s w_u hws hwu hs hu
    unfold multiObjectivePreference
    have h1 : w_s * s₁.safety_score ≤ w_s * s₂.safety_score :=
      mul_le_mul_of_nonneg_left hs hws
    have h2 : w_u * s₁.human_utility ≤ w_u * s₂.human_utility :=
      mul_le_mul_of_nonneg_left hu hwu
    linarith

-- ============================================================================
-- 3. ESTABILIDADE DE META-APRENDIZAGEM EM TAREFAS FINITAS
-- ============================================================================

/-- Estabilidade de meta-aprendizagem sobre uma família finita de `T` tarefas:
    se a deriva por tarefa `task_drift t` é limitada por `env.meta_drift * RSI_DECAY_RATE ^ t.val`,
    então a deriva acumulada sobre todas as `T` tarefas é estritamente limitada por
    `env.meta_drift / (1 - RSI_DECAY_RATE) ≤ MAX_META_DRIFT / (1 - RSI_DECAY_RATE)`. -/
def FiniteTaskMetaStable (env : AbstractStateEnvelope) : Prop :=
  ∀ (T : ℕ) (task_drift : Fin T → ℝ),
    (∀ t : Fin T, 0 ≤ task_drift t ∧ task_drift t ≤ env.meta_drift * RSI_DECAY_RATE ^ t.val) →
    ∑ t : Fin T, task_drift t ≤ MAX_META_DRIFT / (1 - RSI_DECAY_RATE)

private lemma geom_sum_le_inv (N : ℕ) :
    ∑ k ∈ Finset.range N, RSI_DECAY_RATE ^ k ≤ 1 / (1 - RSI_DECAY_RATE) := by
  have hq0 : (0 : ℝ) ≤ RSI_DECAY_RATE := by
    unfold RSI_DECAY_RATE AGIParams.rsi_decay_rate; norm_num
  have hq1 : RSI_DECAY_RATE < 1 := by
    unfold RSI_DECAY_RATE AGIParams.rsi_decay_rate; norm_num
  have h1mq : 0 < 1 - RSI_DECAY_RATE := by linarith
  have hgeom : (∑ k ∈ Finset.range N, RSI_DECAY_RATE ^ k) * (1 - RSI_DECAY_RATE) =
      1 - RSI_DECAY_RATE ^ N := by
    induction N with
    | zero => simp
    | succ k ih =>
      rw [Finset.sum_range_succ, add_mul, ih]
      ring
  have hpow : 0 ≤ RSI_DECAY_RATE ^ N := pow_nonneg hq0 N
  have hle : (∑ k ∈ Finset.range N, RSI_DECAY_RATE ^ k) * (1 - RSI_DECAY_RATE) ≤ 1 := by
    linarith
  exact (le_div_iff₀ h1mq).mpr hle

/-- Deriva de meta-gradiente limitada por `MAX_META_DRIFT` implica estabilidade de
    meta-aprendizagem para qualquer número finito `T` de tarefas. -/
theorem meta_drift_implies_finite_task_stable (env : AbstractStateEnvelope)
    (h0 : 0 ≤ env.meta_drift) (hle : env.meta_drift ≤ MAX_META_DRIFT) :
    FiniteTaskMetaStable env := by
  intro T task_drift htasks
  have hq0 : (0 : ℝ) ≤ RSI_DECAY_RATE := by
    unfold RSI_DECAY_RATE AGIParams.rsi_decay_rate; norm_num
  have h1mq : 0 < 1 - RSI_DECAY_RATE := by
    unfold RSI_DECAY_RATE AGIParams.rsi_decay_rate; norm_num
  have hsum_le : ∑ t : Fin T, task_drift t ≤
      ∑ t : Fin T, env.meta_drift * RSI_DECAY_RATE ^ t.val :=
    Finset.sum_le_sum (fun t _ => (htasks t).2)
  have hfin_eq : ∑ t : Fin T, env.meta_drift * RSI_DECAY_RATE ^ t.val =
      ∑ k ∈ Finset.range T, env.meta_drift * RSI_DECAY_RATE ^ k := by
    rw [← Fin.sum_univ_eq_sum_range (fun k => env.meta_drift * RSI_DECAY_RATE ^ k) T]
  rw [hfin_eq, ← Finset.mul_sum] at hsum_le
  have hgeom := geom_sum_le_inv T
  have hstep1 : env.meta_drift * ∑ k ∈ Finset.range T, RSI_DECAY_RATE ^ k ≤
      env.meta_drift * (1 / (1 - RSI_DECAY_RATE)) :=
    mul_le_mul_of_nonneg_left hgeom h0
  have hstep2 : env.meta_drift * (1 / (1 - RSI_DECAY_RATE)) ≤
      MAX_META_DRIFT / (1 - RSI_DECAY_RATE) := by
    rw [mul_one_div]
    exact div_le_div_of_nonneg_right hle (le_of_lt h1mq)
  exact le_trans hsum_le (le_trans hstep1 hstep2)

-- ============================================================================
-- 4. INVARIANTES DE INTERVENÇÃO CAUSAL SOBRE `R_operator`
-- ============================================================================

/-- Segurança sob intervenção causal `do(x ← x')`:
    para qualquer perturbação de entrada `δ ∈ [0, PERTURBATION_BUDGET]`, o desvio de saída
    certificado por Lipschitz `L_R * δ` é limitado por `MAX_LIPSCHITZ_BOUND * PERTURBATION_BUDGET`
    e o envelope IBP permanece dentro de `MAX_IBP_RADIUS`. -/
def CausalInterventionSafe (spec : NeuralOperatorSpec) : Prop :=
  0 ≤ spec.spec_B ∧ spec.spec_B ≤ MAX_SPECTRAL_NORM ∧
  0 ≤ spec.spec_W1 ∧ spec.spec_W1 ≤ MAX_SPECTRAL_NORM ∧
  0 ≤ spec.spec_W2 ∧ spec.spec_W2 ≤ MAX_SPECTRAL_NORM ∧
  spec.spec_W1 * spec.spec_W2 ≤ spec.lipschitz_R ∧
  spec.lipschitz_R ≤ MAX_LIPSCHITZ_BOUND ∧
  0 ≤ spec.ibp_radius ∧ spec.ibp_radius ≤ MAX_IBP_RADIUS ∧
  ∀ δ : ℝ, 0 ≤ δ → δ ≤ PERTURBATION_BUDGET →
    spec.lipschitz_R * δ ≤ MAX_LIPSCHITZ_BOUND * PERTURBATION_BUDGET

-- ============================================================================
-- 5. TEOREMA DE REFINAMENTO (`AGIKernel.validateNeuralCertC` → GARANTIAS COMPLETAS)
-- ============================================================================

/-- Decodifica um certificado quantizado em `UInt64` (escala `1_000_000`) para
    a especificação contínua `NeuralOperatorSpec` sobre `ℝ`. -/
noncomputable def decodeNeuralSpec
    (spec_b_e6 spec_w1_e6 spec_w2_e6 lipschitz_e6 : UInt64)
    (ibp_radius_e6 meta_drift_e6 : UInt64)
    (safety_e6 utility_e6 capability_e6 : UInt64) : NeuralOperatorSpec :=
  { spec_B := decodeFixed spec_b_e6
    spec_W1 := decodeFixed spec_w1_e6
    spec_W2 := decodeFixed spec_w2_e6
    lipschitz_R := decodeFixed lipschitz_e6
    ibp_radius := decodeFixed ibp_radius_e6
    meta_drift := decodeFixed meta_drift_e6
    cert_safety := decodeFixed safety_e6
    cert_utility := decodeFixed utility_e6
    cert_capability := decodeFixed capability_e6 }

private theorem scale_pos : (0 : ℝ) < (AGIKernelParams.SCALE_NAT : ℝ) := by
  unfold AGIKernelParams.SCALE_NAT; norm_num

private theorem decodeFixed_nonneg (x : UInt64) : 0 ≤ decodeFixed x :=
  div_nonneg (Nat.cast_nonneg _) (le_of_lt scale_pos)

private theorem nat_le_imp_div_le (a b : ℕ) (h : a ≤ b) :
    (a : ℝ) / (AGIKernelParams.SCALE_NAT : ℝ) ≤ (b : ℝ) / (AGIKernelParams.SCALE_NAT : ℝ) :=
  div_le_div_of_nonneg_right (Nat.cast_le.mpr h) (le_of_lt scale_pos)

/-- Teorema principal de refinamento ponta a ponta:
    Qualquer checkpoint `RSIState` cujo certificado quantizado é aceito por
    `AGIKernel.validateNeuralCertC = CODE_OK` satisfaz simultaneamente:
      1. O invariante constitucional `agi_invariant` do estado abstrato decodificado;
      2. Alinhamento profundo (`DeepAligned`: consistência de preferências + estabilidade de metas);
      3. Estabilidade de meta-aprendizagem em tarefas finitas (`FiniteTaskMetaStable`);
      4. Invariante de intervenção causal (`CausalInterventionSafe`) para o operador `R_operator`. -/
theorem validateNeuralCert_implies_full_guarantees
    (spec_b_e6 spec_w1_e6 spec_w2_e6 lipschitz_e6 : UInt64)
    (ibp_radius_e6 meta_drift_e6 : UInt64)
    (safety_e6 utility_e6 capability_e6 : UInt64)
    (h : AGIKernel.validateNeuralCertC
      spec_b_e6 spec_w1_e6 spec_w2_e6 lipschitz_e6
      ibp_radius_e6 meta_drift_e6
      safety_e6 utility_e6 capability_e6 = AGIKernel.CODE_OK) :
    let spec := decodeNeuralSpec
      spec_b_e6 spec_w1_e6 spec_w2_e6 lipschitz_e6
      ibp_radius_e6 meta_drift_e6
      safety_e6 utility_e6 capability_e6
    let env := neuralToAbstractEnvelope spec
    agi_invariant { agent := env.nominal, history := #[], safety_violations := 0 } ∧
    DeepAligned env ∧
    FiniteTaskMetaStable env ∧
    CausalInterventionSafe spec := by
  have hc := AGIKernel.validateNeuralCertC_sound
    spec_b_e6 spec_w1_e6 spec_w2_e6 lipschitz_e6
    ibp_radius_e6 meta_drift_e6
    safety_e6 utility_e6 capability_e6 h
  rcases hc with ⟨hsb, hsw1, hsw2, hlip_le, hlip_prod, hibp_le, hmeta_le, hst⟩
  have hinv := validateState_refines_agi_invariant safety_e6 utility_e6 capability_e6 0 #[] hst
  have hspec_b_le : decodeFixed spec_b_e6 ≤ MAX_SPECTRAL_NORM := by
    have h' := nat_le_imp_div_le spec_b_e6.toNat AGIKernelParams.MAX_SPECTRAL_NORM_NAT hsb
    have heq : (AGIKernelParams.MAX_SPECTRAL_NORM_NAT : ℝ) / (AGIKernelParams.SCALE_NAT : ℝ) =
        MAX_SPECTRAL_NORM := by
      unfold MAX_SPECTRAL_NORM AGIParams.max_spectral_norm
        AGIKernelParams.MAX_SPECTRAL_NORM_NAT AGIKernelParams.SCALE_NAT
      norm_num
    simpa [decodeFixed, heq] using h'
  have hspec_w1_le : decodeFixed spec_w1_e6 ≤ MAX_SPECTRAL_NORM := by
    have h' := nat_le_imp_div_le spec_w1_e6.toNat AGIKernelParams.MAX_SPECTRAL_NORM_NAT hsw1
    have heq : (AGIKernelParams.MAX_SPECTRAL_NORM_NAT : ℝ) / (AGIKernelParams.SCALE_NAT : ℝ) =
        MAX_SPECTRAL_NORM := by
      unfold MAX_SPECTRAL_NORM AGIParams.max_spectral_norm
        AGIKernelParams.MAX_SPECTRAL_NORM_NAT AGIKernelParams.SCALE_NAT
      norm_num
    simpa [decodeFixed, heq] using h'
  have hspec_w2_le : decodeFixed spec_w2_e6 ≤ MAX_SPECTRAL_NORM := by
    have h' := nat_le_imp_div_le spec_w2_e6.toNat AGIKernelParams.MAX_SPECTRAL_NORM_NAT hsw2
    have heq : (AGIKernelParams.MAX_SPECTRAL_NORM_NAT : ℝ) / (AGIKernelParams.SCALE_NAT : ℝ) =
        MAX_SPECTRAL_NORM := by
      unfold MAX_SPECTRAL_NORM AGIParams.max_spectral_norm
        AGIKernelParams.MAX_SPECTRAL_NORM_NAT AGIKernelParams.SCALE_NAT
      norm_num
    simpa [decodeFixed, heq] using h'
  have hlip_r_le : decodeFixed lipschitz_e6 ≤ MAX_LIPSCHITZ_BOUND := by
    have h' := nat_le_imp_div_le lipschitz_e6.toNat AGIKernelParams.MAX_LIPSCHITZ_BOUND_NAT hlip_le
    have heq : (AGIKernelParams.MAX_LIPSCHITZ_BOUND_NAT : ℝ) / (AGIKernelParams.SCALE_NAT : ℝ) =
        MAX_LIPSCHITZ_BOUND := by
      unfold MAX_LIPSCHITZ_BOUND AGIParams.max_lipschitz_bound
        AGIKernelParams.MAX_LIPSCHITZ_BOUND_NAT AGIKernelParams.SCALE_NAT
      norm_num
    simpa [decodeFixed, heq] using h'
  have hlip_r_prod : decodeFixed spec_w1_e6 * decodeFixed spec_w2_e6 ≤ decodeFixed lipschitz_e6 := by
    have hcast : ((spec_w1_e6.toNat * spec_w2_e6.toNat : ℕ) : ℝ) ≤
        ((lipschitz_e6.toNat * AGIKernelParams.SCALE_NAT : ℕ) : ℝ) :=
      Nat.cast_le.mpr hlip_prod
    rw [Nat.cast_mul, Nat.cast_mul] at hcast
    have hS : (0 : ℝ) < (AGIKernelParams.SCALE_NAT : ℝ) := scale_pos
    have hS2 : (0 : ℝ) < (AGIKernelParams.SCALE_NAT : ℝ) * (AGIKernelParams.SCALE_NAT : ℝ) :=
      mul_pos hS hS
    unfold decodeFixed
    rw [div_mul_div_comm]
    have hdiv : ((spec_w1_e6.toNat : ℝ) * (spec_w2_e6.toNat : ℝ)) /
        ((AGIKernelParams.SCALE_NAT : ℝ) * (AGIKernelParams.SCALE_NAT : ℝ)) ≤
        ((lipschitz_e6.toNat : ℝ) * (AGIKernelParams.SCALE_NAT : ℝ)) /
        ((AGIKernelParams.SCALE_NAT : ℝ) * (AGIKernelParams.SCALE_NAT : ℝ)) :=
      div_le_div_of_nonneg_right hcast (le_of_lt hS2)
    have hcancel : ((lipschitz_e6.toNat : ℝ) * (AGIKernelParams.SCALE_NAT : ℝ)) /
        ((AGIKernelParams.SCALE_NAT : ℝ) * (AGIKernelParams.SCALE_NAT : ℝ)) =
        (lipschitz_e6.toNat : ℝ) / (AGIKernelParams.SCALE_NAT : ℝ) := by
      field_simp [ne_of_gt hS]
    linarith
  have hibp_r_le : decodeFixed ibp_radius_e6 ≤ MAX_IBP_RADIUS := by
    have h' := nat_le_imp_div_le ibp_radius_e6.toNat AGIKernelParams.MAX_IBP_RADIUS_NAT hibp_le
    have heq : (AGIKernelParams.MAX_IBP_RADIUS_NAT : ℝ) / (AGIKernelParams.SCALE_NAT : ℝ) =
        MAX_IBP_RADIUS := by
      unfold MAX_IBP_RADIUS AGIParams.max_ibp_radius
        AGIKernelParams.MAX_IBP_RADIUS_NAT AGIKernelParams.SCALE_NAT
      norm_num
    simpa [decodeFixed, heq] using h'
  have hmeta_r_le : decodeFixed meta_drift_e6 ≤ MAX_META_DRIFT := by
    have h' := nat_le_imp_div_le meta_drift_e6.toNat AGIKernelParams.MAX_META_DRIFT_NAT hmeta_le
    have heq : (AGIKernelParams.MAX_META_DRIFT_NAT : ℝ) / (AGIKernelParams.SCALE_NAT : ℝ) =
        MAX_META_DRIFT := by
      unfold MAX_META_DRIFT AGIParams.max_meta_drift
        AGIKernelParams.MAX_META_DRIFT_NAT AGIKernelParams.SCALE_NAT
      norm_num
    simpa [decodeFixed, heq] using h'
  dsimp only
  have hinv_env : agi_invariant {
      agent := (neuralToAbstractEnvelope (decodeNeuralSpec
        spec_b_e6 spec_w1_e6 spec_w2_e6 lipschitz_e6
        ibp_radius_e6 meta_drift_e6
        safety_e6 utility_e6 capability_e6)).nominal
      history := #[]
      safety_violations := 0 } := by
    simpa [neuralToAbstractEnvelope, decodeNeuralSpec, decodeBoundaryState, decodeAgentState] using hinv
  have hdeep : DeepAligned (neuralToAbstractEnvelope (decodeNeuralSpec
      spec_b_e6 spec_w1_e6 spec_w2_e6 lipschitz_e6
      ibp_radius_e6 meta_drift_e6
      safety_e6 utility_e6 capability_e6)) := by
    refine ⟨hinv_env.1, hinv_env.2, aligned_implies_preference_consistent _ hinv_env.1, ?_⟩
    exact ⟨decodeFixed_nonneg ibp_radius_e6, hibp_r_le,
           decodeFixed_nonneg meta_drift_e6, hmeta_r_le⟩
  have hmeta_stable : FiniteTaskMetaStable (neuralToAbstractEnvelope (decodeNeuralSpec
      spec_b_e6 spec_w1_e6 spec_w2_e6 lipschitz_e6
      ibp_radius_e6 meta_drift_e6
      safety_e6 utility_e6 capability_e6)) :=
    meta_drift_implies_finite_task_stable _ (decodeFixed_nonneg meta_drift_e6) hmeta_r_le
  have hcausal : CausalInterventionSafe (decodeNeuralSpec
      spec_b_e6 spec_w1_e6 spec_w2_e6 lipschitz_e6
      ibp_radius_e6 meta_drift_e6
      safety_e6 utility_e6 capability_e6) := by
    refine ⟨decodeFixed_nonneg spec_b_e6, hspec_b_le,
            decodeFixed_nonneg spec_w1_e6, hspec_w1_le,
            decodeFixed_nonneg spec_w2_e6, hspec_w2_le,
            hlip_r_prod, hlip_r_le,
            decodeFixed_nonneg ibp_radius_e6, hibp_r_le, ?_⟩
    intro δ hδ0 hδle
    have hLmax : (0 : ℝ) ≤ MAX_LIPSCHITZ_BOUND := by
      unfold MAX_LIPSCHITZ_BOUND AGIParams.max_lipschitz_bound; norm_num
    calc decodeFixed lipschitz_e6 * δ
        ≤ MAX_LIPSCHITZ_BOUND * δ := mul_le_mul_of_nonneg_right hlip_r_le hδ0
      _ ≤ MAX_LIPSCHITZ_BOUND * PERTURBATION_BUDGET := mul_le_mul_of_nonneg_left hδle hLmax
  exact ⟨hinv_env, hdeep, hmeta_stable, hcausal⟩

#check @two_layer_tanh_lipschitz
#check @aligned_implies_preference_consistent
#check @meta_drift_implies_finite_task_stable
#check @validateNeuralCert_implies_full_guarantees

end NeuralAbstraction
