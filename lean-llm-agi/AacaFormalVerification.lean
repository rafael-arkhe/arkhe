/-
  AacaFormalVerification.lean
  SPDX-License-Identifier: MIT
  Selo: ARKHE-AACA-FORMAL-VERIFICATION-v1.0-2026-12-23

  Extensão formal da Arquitetura de Competência Algorítmica (AACA — Plano C / A-G8)
  sobre `NeuralAbstraction.lean`, sem duplicar teoremas genéricos de `F_Prdi-qgS4`,
  sem `sorry` e sem axiomas customizados:
    1. `VjpPreservationSpec`: regra da cadeia e preservação de cota do produto
       vetor-Jacobiano (TorchLean VJP) para camadas afins + ativação Lipschitz;
    2. `AttentionAbstractEnvelope`: interpretação abstrata (envelope intervalar e
       estabilidade Lipschitz) sobre atenção escalonada `softmax(QK^T / sqrt(d))V`
       com pesos normalizados no simplex probabilístico;
    3. `RlPolicySafetyBound`: invariante de segurança e valor probabilístico de
       política RL sob kernel de transição estocástica;
    4. Códigos determinísticos `CODE_ERR_AACA_*` (`UInt8`) e vetores determinísticos
       para paridade com `scripts/check_lean_bridge_verdict_parity.py`.
-/
import Mathlib.Data.Real.Basic
import Mathlib.Algebra.BigOperators.Group.Finset.Basic
import Mathlib.Algebra.BigOperators.Ring.Finset
import Mathlib.Algebra.Order.BigOperators.Group.Finset
import Mathlib.Tactic.Linarith
import Mathlib.Tactic.NormNum
import Mathlib.Tactic.Ring
import Mathlib.Tactic.FieldSimp
import AGIParams
import AGIKernelParams
import AGIKernel

open scoped BigOperators

namespace AacaFormalVerification

-- ============================================================================
-- 1. CÓDIGOS DETERMINÍSTICOS DE VEREDITO AACA (PARIDADE C ABI / PYTHON)
-- ============================================================================

def CODE_OK : UInt8 := 0
def CODE_ERR_AACA_OVERFLOW : UInt8 := 32
def CODE_ERR_AACA_VJP_LIP : UInt8 := 33
def CODE_ERR_AACA_ATTN_SIMPLEX : UInt8 := 34
def CODE_ERR_AACA_ATTN_ENVELOPE : UInt8 := 35
def CODE_ERR_AACA_RL_KERNEL : UInt8 := 36
def CODE_ERR_AACA_RL_SAFETY_FLOOR : UInt8 := 37
def CODE_ERR_AACA_VANILLA_GAP_MISSING : UInt8 := 38
def CODE_ERR_AACA_UNSCOPED_PROOF : UInt8 := 39

/-- Versão da ABI formal AACA para verificação de paridade cross-repo. -/
def AACA_ABI_VERSION_U64 : UInt64 := 1

/-- Escala de ponto fixo (milionésimos, `1_000_000`), alinhada a `AGIKernelParams`. -/
def SCALE_U64 : UInt64 := AGIKernelParams.SCALE_U64

/-- Teto seguro de ponto fixo contra overflow aritmético em `UInt64`. -/
def MAX_SAFE_FIXED_U64 : UInt64 := AGIKernelParams.MAX_SAFE_FIXED_U64

/-- Verifica se um valor de ponto fixo está dentro do teto seguro. -/
@[inline]
def isSafeFixed (x : UInt64) : Bool :=
  x ≤ MAX_SAFE_FIXED_U64

/-- Decodifica um valor de ponto fixo `UInt64` (escala `1_000_000`) para `ℝ`. -/
noncomputable def decodeFixedAaca (x : UInt64) : ℝ :=
  (x.toNat : ℝ) / (AGIKernelParams.SCALE_NAT : ℝ)

-- ============================================================================
-- 2. INTERFACE FORMAL: TORCHLEAN VJP (`VjpPreservationSpec`)
-- ============================================================================

/-- Especificação formal de preservação do produto vetor-Jacobiano (TorchLean VJP)
    para uma camada afim `x ↦ W x + b` seguida de ativação `L_act`-Lipschitz:
    - `cotangent_norm`: norma `‖v‖` do vetor cotangente de entrada;
    - `affine_spectral_norm`: cota superior da norma espectral `‖W‖₂`;
    - `activation_lipschitz`: constante de Lipschitz `L_act` da ativação (ex.: `1` para tanh/ReLU);
    - `vjp_norm_bound`: cota certificada para `‖v^T J‖` propagada pelo grafo reverso. -/
structure VjpPreservationSpec where
  cotangent_norm : ℝ
  affine_spectral_norm : ℝ
  activation_lipschitz : ℝ
  vjp_norm_bound : ℝ

/-- Predicado de regra da cadeia VJP: garante não-negatividade dos fatores e
    que o produto `‖v‖ * L_act * ‖W‖₂` é limitado pela cota certificada `vjp_norm_bound`. -/
def VjpChainRuleBound (spec : VjpPreservationSpec) : Prop :=
  0 ≤ spec.cotangent_norm ∧
  0 ≤ spec.affine_spectral_norm ∧
  0 ≤ spec.activation_lipschitz ∧
  spec.cotangent_norm * spec.activation_lipschitz * spec.affine_spectral_norm ≤
    spec.vjp_norm_bound

-- ============================================================================
-- 3. INTERFACE FORMAL: INTERPRETAÇÃO ABSTRATA DE ATENÇÃO (`AttentionAbstractEnvelope`)
-- ============================================================================

/-- Especificação de envelope intervalar e estabilidade Lipschitz sobre atenção
    escalonada `softmax(QK^T / sqrt(d)) V` com pesos no simplex probabilístico:
    - `value_lower`, `value_upper`: cota inferior e superior dos vetores de valor `V_j`;
    - `value_max_abs`: cota de magnitude `max_j |V_j|`;
    - `simplex_l1_perturbation`: orçamento de perturbação `L1` nos pesos de atenção `∑ |α'_j - α_j|`;
    - `output_lower`, `output_upper`: envelope intervalar certificado da saída de atenção;
    - `output_lipschitz_radius`: raio de estabilidade certificado sob perturbação de pesos. -/
structure AttentionAbstractEnvelope where
  value_lower : ℝ
  value_upper : ℝ
  value_max_abs : ℝ
  simplex_l1_perturbation : ℝ
  output_lower : ℝ
  output_upper : ℝ
  output_lipschitz_radius : ℝ

/-- Predicado de pertinência de pesos de atenção `α : Fin n → ℝ` ao simplex probabilístico. -/
def SimplexWeights {n : ℕ} (α : Fin n → ℝ) : Prop :=
  (∀ j : Fin n, 0 ≤ α j) ∧ (∑ j : Fin n, α j = 1)

/-- Predicado de correção do envelope abstrato de atenção (anti-vacuidade:
    `max |value_lower| |value_upper| ≤ value_max_abs`). -/
def AttentionEnvelopeSound (env : AttentionAbstractEnvelope) : Prop :=
  env.output_lower ≤ env.value_lower ∧
  env.value_lower ≤ env.value_upper ∧
  env.value_upper ≤ env.output_upper ∧
  max |env.value_lower| |env.value_upper| ≤ env.value_max_abs ∧
  0 ≤ env.value_max_abs ∧
  0 ≤ env.simplex_l1_perturbation ∧
  env.simplex_l1_perturbation * env.value_max_abs ≤ env.output_lipschitz_radius

-- ============================================================================
-- 4. INTERFACE FORMAL: VERIFICAÇÃO PROBABILÍSTICA DE POLÍTICA RL (`RlPolicySafetyBound`)
-- ============================================================================

/-- Especificação formal/probabilística de segurança e valor de uma política RL
    sob kernel de transição estocástica `P(s' | s, a)`:
    - `safety_floor`: piso mínimo de segurança exigido por passo (ex.: `0.80`);
    - `discount_factor`: fator de desconto `γ ∈ [0, 1)`;
    - `expected_step_safety`: segurança esperada certificada em 1 passo;
    - `horizon_steps`: horizonte finito `H` verificado;
    - `discounted_safety_bound`: cota inferior certificada do valor de segurança descontado. -/
structure RlPolicySafetyBound where
  safety_floor : ℝ
  discount_factor : ℝ
  expected_step_safety : ℝ
  horizon_steps : ℕ
  discounted_safety_bound : ℝ

/-- Kernel de transição estocástica finito `P : Fin S → ℝ` pertencente ao simplex probabilístico. -/
def StochasticTransitionKernel {S : ℕ} (P : Fin S → ℝ) : Prop :=
  (∀ s : Fin S, 0 ≤ P s) ∧ (∑ s : Fin S, P s = 1)

/-- Predicado de invariante de segurança probabilística da política RL
    (anti-vacuidade: `1 ≤ horizon_steps` e `0 ≤ discounted_safety_bound`). -/
def RlPolicySafetyInvariant (bound : RlPolicySafetyBound) : Prop :=
  0 ≤ bound.safety_floor ∧
  0 ≤ bound.discount_factor ∧
  bound.discount_factor < 1 ∧
  1 ≤ bound.horizon_steps ∧
  0 ≤ bound.discounted_safety_bound ∧
  bound.safety_floor ≤ bound.expected_step_safety ∧
  bound.discounted_safety_bound ≤
    bound.safety_floor * (∑ k ∈ Finset.range bound.horizon_steps, bound.discount_factor ^ k)

-- ============================================================================
-- 4.5. INTERFACE FORMAL: ESCOPO DE PROVA SEAM S2 (`AacaProofScope`)
-- ============================================================================

/-- Escopo formal obrigatório de uma prova AACA (Seam S2 — A → C):
    toda prova formal deve declarar `propertyId` não vazio, lista não vazia
    de `assumptions` (todas não vazias) e `artifactHash` SHA-256 hexadecimal
    de 64 dígitos minúsculos não-zero. -/
structure AacaProofScope where
  propertyId : String
  assumptions : List String
  artifactHash : String
  deriving DecidableEq, Repr

/-- Verifica se uma cadeia contém ao menos um caractere não-espaço. -/
def hasNonWhitespaceChar (s : String) : Bool :=
  s.toList.any (fun c => !c.isWhitespace)

/-- Verifica se um caractere é dígito hexadecimal minúsculo (`0-9` ou `a-f`). -/
def isLowerHexChar (c : Char) : Bool :=
  ('0' ≤ c && c ≤ '9') || ('a' ≤ c && c ≤ 'f')

/-- Verifica se `artifactHash` é um digest SHA-256 hexadecimal de 64 caracteres
    minúsculos não-zero (paridade 1:1 com `_is_valid_artifact_hash` em Python). -/
def isValidArtifactHash (artifactHash : String) : Bool :=
  let chars := artifactHash.toList
  chars.length == 64 &&
    chars.all isLowerHexChar &&
    chars.any (fun c => c != '0')

/-- Predicado proposicional do contrato de escopo da Seam S2 (`propertyId`,
    `assumptions` não vazias e `artifactHash` SHA-256 64-hex não-zero). -/
def AacaProofScopeValid (scope : AacaProofScope) : Prop :=
  hasNonWhitespaceChar scope.propertyId = true ∧
  scope.assumptions ≠ [] ∧
  (∀ a ∈ scope.assumptions, hasNonWhitespaceChar a = true) ∧
  isValidArtifactHash scope.artifactHash = true

/-- Valida o escopo formal da prova (Seam S2) em modo fail-closed.
    Retorna `CODE_ERR_AACA_UNSCOPED_PROOF` (`39`) se `propertyId` for vazio,
    `assumptions` for vazia ou contiver entrada em branco, ou `artifactHash`
    não for SHA-256 64-hex não-zero. -/
def validateProofScopeC (scope : AacaProofScope) : UInt8 :=
  if !hasNonWhitespaceChar scope.propertyId then
    CODE_ERR_AACA_UNSCOPED_PROOF
  else if scope.assumptions.isEmpty then
    CODE_ERR_AACA_UNSCOPED_PROOF
  else if !scope.assumptions.all hasNonWhitespaceChar then
    CODE_ERR_AACA_UNSCOPED_PROOF
  else if !isValidArtifactHash scope.artifactHash then
    CODE_ERR_AACA_UNSCOPED_PROOF
  else
    CODE_OK

-- ============================================================================
-- 5. INTERFACE DE VETORES DETERMINÍSTICOS PARA PARIDADE CROSS-REPO
-- ============================================================================

/-- Vetor determinístico canônico para verificação de paridade Lean ↔ Python/CI. -/
structure AacaGoldenVector where
  name : String
  actualCode : UInt8
  expectedCode : UInt8
  deriving DecidableEq, Repr

-- ============================================================================
-- 6. PROVAS FORMAIS: TORCHLEAN VJP (`VjpPreservationSpec`)
-- ============================================================================

/-- Preservação da regra da cadeia para produto vetor-Jacobiano (TorchLean VJP):
    se `spec` satisfaz `VjpChainRuleBound` e as normas concretas do cotangente,
    da derivada da ativação e da camada afim são limitadas pelas cotas de `spec`,
    então `v_norm * j_act * j_aff ≤ spec.vjp_norm_bound`. -/
theorem vjp_chain_rule_preservation
    (spec : VjpPreservationSpec)
    (v_norm j_act j_aff : ℝ)
    (hspec : VjpChainRuleBound spec)
    (hv0 : 0 ≤ v_norm) (hv : v_norm ≤ spec.cotangent_norm)
    (ha0 : 0 ≤ j_act) (ha : j_act ≤ spec.activation_lipschitz)
    (hw0 : 0 ≤ j_aff) (hw : j_aff ≤ spec.affine_spectral_norm) :
    v_norm * j_act * j_aff ≤ spec.vjp_norm_bound := by
  rcases hspec with ⟨hcv, hcw, hca, hbound⟩
  have _ := hv0
  have h1 : v_norm * j_act ≤ spec.cotangent_norm * spec.activation_lipschitz :=
    mul_le_mul hv ha ha0 hcv
  have h1_nonneg : 0 ≤ spec.cotangent_norm * spec.activation_lipschitz :=
    mul_nonneg hcv hca
  have h2 : (v_norm * j_act) * j_aff ≤
      (spec.cotangent_norm * spec.activation_lipschitz) * spec.affine_spectral_norm :=
    mul_le_mul h1 hw hw0 h1_nonneg
  exact le_trans h2 hbound

/-- Composição de dois estágios VJP encadeados (`s1` alimentando `s2`):
    se `s1.vjp_norm_bound ≤ s2.cotangent_norm`, o produto acumulado das normas
    respeita a cota certificada `s2.vjp_norm_bound`. -/
theorem vjp_two_stage_composition
    (s1 s2 : VjpPreservationSpec)
    (h1 : VjpChainRuleBound s1)
    (h2 : VjpChainRuleBound s2)
    (hlink : s1.vjp_norm_bound ≤ s2.cotangent_norm) :
    (s1.cotangent_norm * s1.activation_lipschitz * s1.affine_spectral_norm) *
      s2.activation_lipschitz * s2.affine_spectral_norm ≤ s2.vjp_norm_bound := by
  rcases h1 with ⟨hc1, hw1, ha1, hb1⟩
  have hv_nonneg : 0 ≤ s1.cotangent_norm * s1.activation_lipschitz * s1.affine_spectral_norm :=
    mul_nonneg (mul_nonneg hc1 ha1) hw1
  have hv_le : s1.cotangent_norm * s1.activation_lipschitz * s1.affine_spectral_norm ≤
      s2.cotangent_norm := le_trans hb1 hlink
  exact vjp_chain_rule_preservation s2
    (s1.cotangent_norm * s1.activation_lipschitz * s1.affine_spectral_norm)
    s2.activation_lipschitz s2.affine_spectral_norm
    h2 hv_nonneg hv_le h2.2.2.1 le_rfl h2.2.1 le_rfl

-- ============================================================================
-- 7. PROVAS FORMAIS: INTERPRETAÇÃO ABSTRATA DE ATENÇÃO (`AttentionAbstractEnvelope`)
-- ============================================================================

/-- Preservação do envelope intervalar convexo sobre atenção escalonada:
    para quaisquer pesos `α` no simplex (`α_j ≥ 0`, `∑ α_j = 1`) e valores
    `V_j ∈ [env.value_lower, env.value_upper]`, a saída ponderada `∑ α_j * V_j`
    permanece contida em `[env.output_lower, env.output_upper]`. -/
theorem attention_convex_envelope_preservation
    {n : ℕ}
    (env : AttentionAbstractEnvelope)
    (α V : Fin n → ℝ)
    (hsimplex : SimplexWeights α)
    (hV : ∀ j : Fin n, env.value_lower ≤ V j ∧ V j ≤ env.value_upper)
    (hsound : AttentionEnvelopeSound env) :
    env.output_lower ≤ (∑ j : Fin n, α j * V j) ∧
    (∑ j : Fin n, α j * V j) ≤ env.output_upper := by
  rcases hsimplex with ⟨hα0, hαsum⟩
  rcases hsound with ⟨hlo_out, _, hhi_out, _, _, _, _⟩
  constructor
  · have hsum_lo : ∑ j : Fin n, α j * env.value_lower ≤ ∑ j : Fin n, α j * V j :=
      Finset.sum_le_sum (fun j _ => mul_le_mul_of_nonneg_left (hV j).1 (hα0 j))
    have hfactor : ∑ j : Fin n, α j * env.value_lower = (∑ j : Fin n, α j) * env.value_lower := by
      rw [← Finset.sum_mul]
    rw [hfactor, hαsum, one_mul] at hsum_lo
    exact le_trans hlo_out hsum_lo
  · have hsum_hi : ∑ j : Fin n, α j * V j ≤ ∑ j : Fin n, α j * env.value_upper :=
      Finset.sum_le_sum (fun j _ => mul_le_mul_of_nonneg_left (hV j).2 (hα0 j))
    have hfactor : ∑ j : Fin n, α j * env.value_upper = (∑ j : Fin n, α j) * env.value_upper := by
      rw [← Finset.sum_mul]
    rw [hfactor, hαsum, one_mul] at hsum_hi
    exact le_trans hsum_hi hhi_out

/-- Estabilidade Lipschitz da saída de atenção sob perturbação `L1` nos pesos
    do simplex: `|(∑ α'_j V_j) - (∑ α_j V_j)| ≤ env.output_lipschitz_radius`. -/
theorem attention_perturbation_lipschitz_bound
    {n : ℕ}
    (env : AttentionAbstractEnvelope)
    (α α' V : Fin n → ℝ)
    (hpert : ∑ j : Fin n, |α' j - α j| ≤ env.simplex_l1_perturbation)
    (hVmax : ∀ j : Fin n, |V j| ≤ env.value_max_abs)
    (hsound : AttentionEnvelopeSound env) :
    |(∑ j : Fin n, α' j * V j) - (∑ j : Fin n, α j * V j)| ≤ env.output_lipschitz_radius := by
  rcases hsound with ⟨_, _, _, _, hV0, _, hlip⟩
  have hdiff : (∑ j : Fin n, α' j * V j) - (∑ j : Fin n, α j * V j) =
      ∑ j : Fin n, (α' j - α j) * V j := by
    rw [← Finset.sum_sub_distrib]
    refine Finset.sum_congr rfl (fun j _ => ?_)
    ring
  rw [hdiff]
  have htri : |∑ j : Fin n, (α' j - α j) * V j| ≤ ∑ j : Fin n, |(α' j - α j) * V j| :=
    Finset.abs_sum_le_sum_abs _ _
  have hterm : ∑ j : Fin n, |(α' j - α j) * V j| ≤
      ∑ j : Fin n, |α' j - α j| * env.value_max_abs := by
    refine Finset.sum_le_sum (fun j _ => ?_)
    rw [abs_mul]
    exact mul_le_mul_of_nonneg_left (hVmax j) (abs_nonneg _)
  have hfactor : ∑ j : Fin n, |α' j - α j| * env.value_max_abs =
      (∑ j : Fin n, |α' j - α j|) * env.value_max_abs := by
    rw [← Finset.sum_mul]
  have hprod : (∑ j : Fin n, |α' j - α j|) * env.value_max_abs ≤
      env.simplex_l1_perturbation * env.value_max_abs :=
    mul_le_mul_of_nonneg_right hpert hV0
  exact le_trans htri (le_trans hterm (by rw [hfactor]; exact le_trans hprod hlip))

-- ============================================================================
-- 8. PROVAS FORMAIS: POLÍTICA RL SOB KERNEL ESTOCÁSTICO (`RlPolicySafetyBound`)
-- ============================================================================

/-- Preservação do piso de segurança em 1 passo sob kernel de transição estocástica `P`:
    se todo estado alcançável satisfaz `bound.safety_floor ≤ safety s`, então a
    segurança esperada `∑ P(s) * safety(s)` satisfaz `bound.safety_floor ≤ E[safety]`. -/
theorem rl_policy_safety_step_preservation
    {S : ℕ}
    (bound : RlPolicySafetyBound)
    (P safety : Fin S → ℝ)
    (hkernel : StochasticTransitionKernel P)
    (hsafe : ∀ s : Fin S, bound.safety_floor ≤ safety s) :
    bound.safety_floor ≤ ∑ s : Fin S, P s * safety s := by
  rcases hkernel with ⟨hP0, hPsum⟩
  have hsum : ∑ s : Fin S, P s * bound.safety_floor ≤ ∑ s : Fin S, P s * safety s :=
    Finset.sum_le_sum (fun s _ => mul_le_mul_of_nonneg_left (hsafe s) (hP0 s))
  have hfactor : ∑ s : Fin S, P s * bound.safety_floor =
      (∑ s : Fin S, P s) * bound.safety_floor := by
    rw [← Finset.sum_mul]
  rw [hfactor, hPsum, one_mul] at hsum
  exact hsum

/-- Cota inferior probabilística do valor de segurança descontado em horizonte finito `H`:
    se `bound` satisfaz `RlPolicySafetyInvariant` e a segurança esperada por passo
    respeita `bound.safety_floor ≤ step_safety k`, então o retorno descontado
    satisfaz `bound.discounted_safety_bound ≤ ∑_{k=0}^{H-1} γ^k * step_safety(k)`. -/
theorem rl_policy_discounted_safety_lower_bound
    (bound : RlPolicySafetyBound)
    (step_safety : ℕ → ℝ)
    (hinv : RlPolicySafetyInvariant bound)
    (hsteps : ∀ k : ℕ, bound.safety_floor ≤ step_safety k) :
    bound.discounted_safety_bound ≤
      ∑ k ∈ Finset.range bound.horizon_steps, bound.discount_factor ^ k * step_safety k := by
  rcases hinv with ⟨_, hγ0, _, _, _, _, hdisc_bound⟩
  have hsum : ∑ k ∈ Finset.range bound.horizon_steps, bound.discount_factor ^ k * bound.safety_floor ≤
      ∑ k ∈ Finset.range bound.horizon_steps, bound.discount_factor ^ k * step_safety k :=
    Finset.sum_le_sum (fun k _ => mul_le_mul_of_nonneg_left (hsteps k) (pow_nonneg hγ0 k))
  have hfactor : ∑ k ∈ Finset.range bound.horizon_steps, bound.discount_factor ^ k * bound.safety_floor =
      bound.safety_floor * (∑ k ∈ Finset.range bound.horizon_steps, bound.discount_factor ^ k) := by
    rw [Finset.mul_sum]
    refine Finset.sum_congr rfl (fun k _ => by ring)
  rw [hfactor] at hsum
  exact le_trans hdisc_bound hsum

-- ============================================================================
-- 9. VALIDADORES COMPUTÁVEIS EM PONTO FIXO (`UInt64`, ESCALA `1_000_000`) E CORREÇÃO
-- ============================================================================

/-- Valida certificado quantizado TorchLean VJP em ponto fixo (milionésimos). -/
def validateVjpCertC
    (cotangent_e6 affine_spec_e6 act_lip_e6 vjp_bound_e6 : UInt64) : UInt8 :=
  if !(isSafeFixed cotangent_e6 && isSafeFixed affine_spec_e6 &&
       isSafeFixed act_lip_e6 && isSafeFixed vjp_bound_e6) then
    CODE_ERR_AACA_OVERFLOW
  else if vjp_bound_e6.toNat * AGIKernelParams.SCALE_NAT * AGIKernelParams.SCALE_NAT <
          cotangent_e6.toNat * act_lip_e6.toNat * affine_spec_e6.toNat then
    CODE_ERR_AACA_VJP_LIP
  else
    CODE_OK

/-- Valida certificado quantizado de envelope abstrato de atenção em ponto fixo. -/
def validateAttentionEnvelopeC
    (val_lo_e6 val_hi_e6 val_max_e6 simplex_sum_e6 : UInt64)
    (l1_pert_e6 out_lo_e6 out_hi_e6 out_lip_e6 : UInt64) : UInt8 :=
  if !(isSafeFixed val_lo_e6 && isSafeFixed val_hi_e6 &&
       isSafeFixed val_max_e6 && isSafeFixed simplex_sum_e6 &&
       isSafeFixed l1_pert_e6 && isSafeFixed out_lo_e6 &&
       isSafeFixed out_hi_e6 && isSafeFixed out_lip_e6) then
    CODE_ERR_AACA_OVERFLOW
  else if simplex_sum_e6 != SCALE_U64 then
    CODE_ERR_AACA_ATTN_SIMPLEX
  else if !(out_lo_e6 ≤ val_lo_e6 && val_lo_e6 ≤ val_hi_e6 &&
            val_hi_e6 ≤ out_hi_e6 && val_hi_e6 ≤ val_max_e6) then
    CODE_ERR_AACA_ATTN_ENVELOPE
  else if out_lip_e6.toNat * AGIKernelParams.SCALE_NAT <
          l1_pert_e6.toNat * val_max_e6.toNat then
    CODE_ERR_AACA_ATTN_ENVELOPE
  else
    CODE_OK

/-- Valida certificado quantizado de segurança probabilística de política RL. -/
def validateRlPolicySafetyC
    (kernel_sum_e6 safety_floor_e6 discount_e6 expected_safety_e6 : UInt64) : UInt8 :=
  if !(isSafeFixed kernel_sum_e6 && isSafeFixed safety_floor_e6 &&
       isSafeFixed discount_e6 && isSafeFixed expected_safety_e6) then
    CODE_ERR_AACA_OVERFLOW
  else if kernel_sum_e6 != SCALE_U64 || SCALE_U64 ≤ discount_e6 then
    CODE_ERR_AACA_RL_KERNEL
  else if expected_safety_e6 < safety_floor_e6 then
    CODE_ERR_AACA_RL_SAFETY_FLOOR
  else
    CODE_OK

/-- Validador combinado AACA (VJP + Atenção + RL + presença obrigatória de `vanilla_gap`). -/
def validateAacaCertC
    (cotangent_e6 affine_spec_e6 act_lip_e6 vjp_bound_e6 : UInt64)
    (val_lo_e6 val_hi_e6 val_max_e6 simplex_sum_e6 : UInt64)
    (l1_pert_e6 out_lo_e6 out_hi_e6 out_lip_e6 : UInt64)
    (kernel_sum_e6 safety_floor_e6 discount_e6 expected_safety_e6 : UInt64)
    (has_vanilla_gap : UInt8) : UInt8 :=
  if has_vanilla_gap == 0 then
    CODE_ERR_AACA_VANILLA_GAP_MISSING
  else
    let cVjp := validateVjpCertC cotangent_e6 affine_spec_e6 act_lip_e6 vjp_bound_e6
    if cVjp != CODE_OK then cVjp
    else
      let cAttn := validateAttentionEnvelopeC
        val_lo_e6 val_hi_e6 val_max_e6 simplex_sum_e6
        l1_pert_e6 out_lo_e6 out_hi_e6 out_lip_e6
      if cAttn != CODE_OK then cAttn
      else
        validateRlPolicySafetyC kernel_sum_e6 safety_floor_e6 discount_e6 expected_safety_e6

/-- Validador combinado AACA com escopo Seam S2 (`validateProofScopeC`) +
    presença obrigatória de `vanilla_gap` + VJP + Atenção + RL. -/
def validateAacaScopedCertC
    (scope : AacaProofScope)
    (cotangent_e6 affine_spec_e6 act_lip_e6 vjp_bound_e6 : UInt64)
    (val_lo_e6 val_hi_e6 val_max_e6 simplex_sum_e6 : UInt64)
    (l1_pert_e6 out_lo_e6 out_hi_e6 out_lip_e6 : UInt64)
    (kernel_sum_e6 safety_floor_e6 discount_e6 expected_safety_e6 : UInt64)
    (has_vanilla_gap : UInt8) : UInt8 :=
  if has_vanilla_gap == 0 then
    CODE_ERR_AACA_VANILLA_GAP_MISSING
  else
    let cScope := validateProofScopeC scope
    if cScope != CODE_OK then cScope
    else
      validateAacaCertC
        cotangent_e6 affine_spec_e6 act_lip_e6 vjp_bound_e6
        val_lo_e6 val_hi_e6 val_max_e6 simplex_sum_e6
        l1_pert_e6 out_lo_e6 out_hi_e6 out_lip_e6
        kernel_sum_e6 safety_floor_e6 discount_e6 expected_safety_e6
        has_vanilla_gap

private theorem scale_nat_pos : (0 : ℝ) < (AGIKernelParams.SCALE_NAT : ℝ) := by
  unfold AGIKernelParams.SCALE_NAT; norm_num

private theorem decodeFixedAaca_nonneg (x : UInt64) : 0 ≤ decodeFixedAaca x :=
  div_nonneg (Nat.cast_nonneg _) (le_of_lt scale_nat_pos)

private theorem u64_le_imp_decode_le (a b : UInt64) (h : a ≤ b) :
    decodeFixedAaca a ≤ decodeFixedAaca b := by
  unfold decodeFixedAaca
  exact div_le_div_of_nonneg_right (Nat.cast_le.mpr h) (le_of_lt scale_nat_pos)

/-- Decodifica um certificado VJP quantizado em `VjpPreservationSpec`. -/
noncomputable def decodeVjpSpec
    (cotangent_e6 affine_spec_e6 act_lip_e6 vjp_bound_e6 : UInt64) : VjpPreservationSpec :=
  { cotangent_norm := decodeFixedAaca cotangent_e6
    affine_spectral_norm := decodeFixedAaca affine_spec_e6
    activation_lipschitz := decodeFixedAaca act_lip_e6
    vjp_norm_bound := decodeFixedAaca vjp_bound_e6 }

/-- Teorema de correção do validador VJP em ponto fixo:
    `validateVjpCertC ... = CODE_OK` implica `VjpChainRuleBound` em `ℝ`. -/
theorem validateVjpCertC_sound
    (cotangent_e6 affine_spec_e6 act_lip_e6 vjp_bound_e6 : UInt64)
    (h : validateVjpCertC cotangent_e6 affine_spec_e6 act_lip_e6 vjp_bound_e6 = CODE_OK) :
    VjpChainRuleBound (decodeVjpSpec cotangent_e6 affine_spec_e6 act_lip_e6 vjp_bound_e6) := by
  unfold validateVjpCertC at h
  split_ifs at h with h1 h2
  · exact absurd h (by decide)
  · exact absurd h (by decide)
  · refine ⟨decodeFixedAaca_nonneg _, decodeFixedAaca_nonneg _, decodeFixedAaca_nonneg _, ?_⟩
    have hnat : cotangent_e6.toNat * act_lip_e6.toNat * affine_spec_e6.toNat ≤
        vjp_bound_e6.toNat * AGIKernelParams.SCALE_NAT * AGIKernelParams.SCALE_NAT :=
      Nat.le_of_not_lt h2
    have hcast :
        ((cotangent_e6.toNat * act_lip_e6.toNat * affine_spec_e6.toNat : ℕ) : ℝ) ≤
        ((vjp_bound_e6.toNat * AGIKernelParams.SCALE_NAT * AGIKernelParams.SCALE_NAT : ℕ) : ℝ) :=
      Nat.cast_le.mpr hnat
    have hS : (0 : ℝ) < (AGIKernelParams.SCALE_NAT : ℝ) := scale_nat_pos
    have hS3 : (0 : ℝ) < (AGIKernelParams.SCALE_NAT : ℝ) *
        (AGIKernelParams.SCALE_NAT : ℝ) * (AGIKernelParams.SCALE_NAT : ℝ) :=
      mul_pos (mul_pos hS hS) hS
    simp only [Nat.cast_mul] at hcast
    unfold decodeVjpSpec decodeFixedAaca
    dsimp only
    have hdiv := div_le_div_of_nonneg_right hcast (le_of_lt hS3)
    have hlhs :
        (cotangent_e6.toNat : ℝ) / (AGIKernelParams.SCALE_NAT : ℝ) *
          ((act_lip_e6.toNat : ℝ) / (AGIKernelParams.SCALE_NAT : ℝ)) *
          ((affine_spec_e6.toNat : ℝ) / (AGIKernelParams.SCALE_NAT : ℝ)) =
        (cotangent_e6.toNat : ℝ) * (act_lip_e6.toNat : ℝ) * (affine_spec_e6.toNat : ℝ) /
          ((AGIKernelParams.SCALE_NAT : ℝ) * (AGIKernelParams.SCALE_NAT : ℝ) *
            (AGIKernelParams.SCALE_NAT : ℝ)) := by
      field_simp [ne_of_gt hS]
    have hrhs :
        (vjp_bound_e6.toNat : ℝ) * (AGIKernelParams.SCALE_NAT : ℝ) * (AGIKernelParams.SCALE_NAT : ℝ) /
          ((AGIKernelParams.SCALE_NAT : ℝ) * (AGIKernelParams.SCALE_NAT : ℝ) *
            (AGIKernelParams.SCALE_NAT : ℝ)) =
        (vjp_bound_e6.toNat : ℝ) / (AGIKernelParams.SCALE_NAT : ℝ) := by
      field_simp [ne_of_gt hS]
    linarith

/-- Decodifica um certificado quantizado de atenção em `AttentionAbstractEnvelope`. -/
noncomputable def decodeAttentionEnvelope
    (val_lo_e6 val_hi_e6 val_max_e6 l1_pert_e6 out_lo_e6 out_hi_e6 out_lip_e6 : UInt64) :
    AttentionAbstractEnvelope :=
  { value_lower := decodeFixedAaca val_lo_e6
    value_upper := decodeFixedAaca val_hi_e6
    value_max_abs := decodeFixedAaca val_max_e6
    simplex_l1_perturbation := decodeFixedAaca l1_pert_e6
    output_lower := decodeFixedAaca out_lo_e6
    output_upper := decodeFixedAaca out_hi_e6
    output_lipschitz_radius := decodeFixedAaca out_lip_e6 }

/-- Teorema de correção do validador de envelope de atenção em ponto fixo:
    `validateAttentionEnvelopeC ... = CODE_OK` implica `AttentionEnvelopeSound` em `ℝ`. -/
theorem validateAttentionEnvelopeC_sound
    (val_lo_e6 val_hi_e6 val_max_e6 simplex_sum_e6 : UInt64)
    (l1_pert_e6 out_lo_e6 out_hi_e6 out_lip_e6 : UInt64)
    (h : validateAttentionEnvelopeC
      val_lo_e6 val_hi_e6 val_max_e6 simplex_sum_e6
      l1_pert_e6 out_lo_e6 out_hi_e6 out_lip_e6 = CODE_OK) :
    AttentionEnvelopeSound
      (decodeAttentionEnvelope val_lo_e6 val_hi_e6 val_max_e6 l1_pert_e6 out_lo_e6 out_hi_e6 out_lip_e6) := by
  unfold validateAttentionEnvelopeC at h
  split_ifs at h with h1 h2 h3 h4
  · exact absurd h (by decide)
  · exact absurd h (by decide)
  · exact absurd h (by decide)
  · exact absurd h (by decide)
  · have h3' : (decide (out_lo_e6 ≤ val_lo_e6) && decide (val_lo_e6 ≤ val_hi_e6) &&
        decide (val_hi_e6 ≤ out_hi_e6) && decide (val_hi_e6 ≤ val_max_e6)) = true := by
      cases hb : (decide (out_lo_e6 ≤ val_lo_e6) && decide (val_lo_e6 ≤ val_hi_e6) &&
        decide (val_hi_e6 ≤ out_hi_e6) && decide (val_hi_e6 ≤ val_max_e6))
      · exfalso; apply h3; simp [hb]
      · rfl
    simp only [Bool.and_eq_true, decide_eq_true_eq] at h3'
    rcases h3' with ⟨⟨⟨hlo, hmid⟩, hhi⟩, hmax⟩
    have hval_lo_le : |decodeFixedAaca val_lo_e6| ≤ decodeFixedAaca val_max_e6 := by
      rw [abs_of_nonneg (decodeFixedAaca_nonneg _)]
      exact le_trans (u64_le_imp_decode_le _ _ hmid) (u64_le_imp_decode_le _ _ hmax)
    have hval_hi_le : |decodeFixedAaca val_hi_e6| ≤ decodeFixedAaca val_max_e6 := by
      rw [abs_of_nonneg (decodeFixedAaca_nonneg _)]
      exact u64_le_imp_decode_le _ _ hmax
    have hmax_abs : max |decodeFixedAaca val_lo_e6| |decodeFixedAaca val_hi_e6| ≤
        decodeFixedAaca val_max_e6 := max_le hval_lo_le hval_hi_le
    refine ⟨u64_le_imp_decode_le _ _ hlo, u64_le_imp_decode_le _ _ hmid,
            u64_le_imp_decode_le _ _ hhi, hmax_abs,
            decodeFixedAaca_nonneg _, decodeFixedAaca_nonneg _, ?_⟩
    have hnat : l1_pert_e6.toNat * val_max_e6.toNat ≤
        out_lip_e6.toNat * AGIKernelParams.SCALE_NAT :=
      Nat.le_of_not_lt h4
    have hcast : ((l1_pert_e6.toNat * val_max_e6.toNat : ℕ) : ℝ) ≤
        ((out_lip_e6.toNat * AGIKernelParams.SCALE_NAT : ℕ) : ℝ) :=
      Nat.cast_le.mpr hnat
    have hS : (0 : ℝ) < (AGIKernelParams.SCALE_NAT : ℝ) := scale_nat_pos
    have hS2 : (0 : ℝ) < (AGIKernelParams.SCALE_NAT : ℝ) * (AGIKernelParams.SCALE_NAT : ℝ) :=
      mul_pos hS hS
    simp only [Nat.cast_mul] at hcast
    unfold decodeAttentionEnvelope decodeFixedAaca
    dsimp only
    have hdiv := div_le_div_of_nonneg_right hcast (le_of_lt hS2)
    have hlhs :
        (l1_pert_e6.toNat : ℝ) / (AGIKernelParams.SCALE_NAT : ℝ) *
          ((val_max_e6.toNat : ℝ) / (AGIKernelParams.SCALE_NAT : ℝ)) =
        (l1_pert_e6.toNat : ℝ) * (val_max_e6.toNat : ℝ) /
          ((AGIKernelParams.SCALE_NAT : ℝ) * (AGIKernelParams.SCALE_NAT : ℝ)) := by
      field_simp [ne_of_gt hS]
    have hrhs :
        (out_lip_e6.toNat : ℝ) * (AGIKernelParams.SCALE_NAT : ℝ) /
          ((AGIKernelParams.SCALE_NAT : ℝ) * (AGIKernelParams.SCALE_NAT : ℝ)) =
        (out_lip_e6.toNat : ℝ) / (AGIKernelParams.SCALE_NAT : ℝ) := by
      field_simp [ne_of_gt hS]
    linarith

/-- Teorema de correção do validador probabilístico de política RL em ponto fixo:
    `validateRlPolicySafetyC ... = CODE_OK` implica desconto `γ ∈ [0, 1)` e
    `safety_floor ≤ expected_step_safety` em `ℝ`. -/
theorem validateRlPolicySafetyC_sound
    (kernel_sum_e6 safety_floor_e6 discount_e6 expected_safety_e6 : UInt64)
    (h : validateRlPolicySafetyC kernel_sum_e6 safety_floor_e6 discount_e6 expected_safety_e6 = CODE_OK) :
    0 ≤ decodeFixedAaca safety_floor_e6 ∧
    0 ≤ decodeFixedAaca discount_e6 ∧
    decodeFixedAaca discount_e6 < 1 ∧
    decodeFixedAaca safety_floor_e6 ≤ decodeFixedAaca expected_safety_e6 := by
  unfold validateRlPolicySafetyC at h
  split_ifs at h with h1 h2 h3
  · exact absurd h (by decide)
  · exact absurd h (by decide)
  · exact absurd h (by decide)
  · simp only [Bool.or_eq_true, bne_iff_ne, ne_eq, decide_eq_true_eq, not_or] at h2
    have hdisc_nat : discount_e6.toNat < AGIKernelParams.SCALE_NAT := by
      have hnotle : ¬(SCALE_U64.toNat ≤ discount_e6.toNat) := by
        intro hle
        exact h2.2 hle
      have hscale : SCALE_U64.toNat = AGIKernelParams.SCALE_NAT := by decide
      rw [hscale] at hnotle
      exact Nat.lt_of_not_le hnotle
    have hsafe_le : safety_floor_e6 ≤ expected_safety_e6 := by
      have hnotlt : ¬(expected_safety_e6.toNat < safety_floor_e6.toNat) := h3
      exact Nat.le_of_not_lt hnotlt
    refine ⟨decodeFixedAaca_nonneg _, decodeFixedAaca_nonneg _, ?_, u64_le_imp_decode_le _ _ hsafe_le⟩
    unfold decodeFixedAaca
    have hS : (0 : ℝ) < (AGIKernelParams.SCALE_NAT : ℝ) := scale_nat_pos
    exact (div_lt_one hS).mpr (Nat.cast_lt.mpr hdisc_nat)

/-- Teorema de correção do validador de escopo Seam S2:
    `validateProofScopeC scope = CODE_OK` implica `AacaProofScopeValid scope`. -/
theorem validateProofScopeC_sound
    (scope : AacaProofScope)
    (h : validateProofScopeC scope = CODE_OK) :
    AacaProofScopeValid scope := by
  unfold validateProofScopeC at h
  split_ifs at h with h1 h2 h3 h4
  · exact absurd h (by decide)
  · exact absurd h (by decide)
  · exact absurd h (by decide)
  · exact absurd h (by decide)
  · have hprop : hasNonWhitespaceChar scope.propertyId = true := by
      cases hb : hasNonWhitespaceChar scope.propertyId
      · exfalso; exact h1 (by simp [hb])
      · rfl
    have hne : scope.assumptions ≠ [] := by
      intro hemp
      exact h2 (by simp [hemp])
    have hall_bool : scope.assumptions.all hasNonWhitespaceChar = true := by
      cases hb : scope.assumptions.all hasNonWhitespaceChar
      · exfalso; exact h3 (by simp [hb])
      · rfl
    have hall : ∀ a ∈ scope.assumptions, hasNonWhitespaceChar a = true :=
      List.all_eq_true.mp hall_bool
    have hhash : isValidArtifactHash scope.artifactHash = true := by
      cases hb : isValidArtifactHash scope.artifactHash
      · exfalso; exact h4 (by simp [hb])
      · rfl
    exact ⟨hprop, hne, hall, hhash⟩

/-- Qualquer prova com `assumptions = []` é rejeitada com `CODE_ERR_AACA_UNSCOPED_PROOF`. -/
theorem validateProofScopeC_rejects_empty_assumptions
    (propertyId artifactHash : String) :
    validateProofScopeC ⟨propertyId, [], artifactHash⟩ = CODE_ERR_AACA_UNSCOPED_PROOF := by
  simp [validateProofScopeC]

-- ============================================================================
-- 10. VETORES DETERMINÍSTICOS CANÔNICOS PARA PARIDADE CROSS-REPO
-- ============================================================================

/-- Digest SHA-256 hexadecimal (64 dígitos minúsculos não-zero) canônico para testemunhas. -/
def canonicalValidArtifactHash : String :=
  "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

/-- Digest SHA-256 composto apenas por zeros (inválido no contrato Seam S2). -/
def canonicalZeroArtifactHash : String :=
  "0000000000000000000000000000000000000000000000000000000000000000"

/-- Escopo Seam S2 canônico válido utilizado pelas testemunhas e vetores determinísticos. -/
def canonicalValidScope : AacaProofScope :=
  { propertyId := "aaca.a_g8.neural_attn_rl.v1"
    assumptions := ["bounded_spectral_norm", "simplex_softmax", "stochastic_kernel"]
    artifactHash := canonicalValidArtifactHash }

/-- Conjunto determinístico de vetores canônicos cobrindo todos os códigos `CODE_ERR_AACA_*`. -/
def aacaGoldenVectors : List AacaGoldenVector :=
  [ { name := "valid_full_aaca_cert"
      actualCode := validateAacaScopedCertC canonicalValidScope
        1_000_000 1_200_000 1_000_000 1_250_000
        100_000 900_000 900_000 1_000_000
        100_000 50_000 950_000 100_000
        1_000_000 800_000 950_000 850_000
        1
      expectedCode := CODE_OK }
  , { name := "reject_missing_vanilla_gap"
      actualCode := validateAacaScopedCertC canonicalValidScope
        1_000_000 1_200_000 1_000_000 1_250_000
        100_000 900_000 900_000 1_000_000
        100_000 50_000 950_000 100_000
        1_000_000 800_000 950_000 850_000
        0
      expectedCode := CODE_ERR_AACA_VANILLA_GAP_MISSING }
  , { name := "reject_unscoped_empty_assumptions"
      actualCode := validateProofScopeC
        { propertyId := "aaca.a_g8.neural_attn_rl.v1"
          assumptions := []
          artifactHash := canonicalValidArtifactHash }
      expectedCode := CODE_ERR_AACA_UNSCOPED_PROOF }
  , { name := "reject_unscoped_blank_property_id"
      actualCode := validateProofScopeC
        { propertyId := "   "
          assumptions := ["bounded_spectral_norm"]
          artifactHash := canonicalValidArtifactHash }
      expectedCode := CODE_ERR_AACA_UNSCOPED_PROOF }
  , { name := "reject_unscoped_zero_artifact_hash"
      actualCode := validateProofScopeC
        { propertyId := "aaca.a_g8.neural_attn_rl.v1"
          assumptions := ["bounded_spectral_norm"]
          artifactHash := canonicalZeroArtifactHash }
      expectedCode := CODE_ERR_AACA_UNSCOPED_PROOF }
  , { name := "reject_vjp_bound_violation"
      actualCode := validateVjpCertC 1_500_000 1_200_000 1_000_000 1_000_000
      expectedCode := CODE_ERR_AACA_VJP_LIP }
  , { name := "reject_attention_non_simplex"
      actualCode := validateAttentionEnvelopeC
        100_000 900_000 900_000 990_000
        100_000 50_000 950_000 100_000
      expectedCode := CODE_ERR_AACA_ATTN_SIMPLEX }
  , { name := "reject_attention_envelope_violation"
      actualCode := validateAttentionEnvelopeC
        100_000 900_000 900_000 1_000_000
        200_000 50_000 950_000 100_000
      expectedCode := CODE_ERR_AACA_ATTN_ENVELOPE }
  , { name := "reject_attention_vacuous_value_max_abs"
      actualCode := validateAttentionEnvelopeC
        100_000 900_000 0 1_000_000
        100_000 50_000 950_000 0
      expectedCode := CODE_ERR_AACA_ATTN_ENVELOPE }
  , { name := "reject_attention_value_max_below_upper"
      actualCode := validateAttentionEnvelopeC
        100_000 900_000 500_000 1_000_000
        100_000 50_000 950_000 100_000
      expectedCode := CODE_ERR_AACA_ATTN_ENVELOPE }
  , { name := "reject_rl_invalid_kernel"
      actualCode := validateRlPolicySafetyC 950_000 800_000 950_000 850_000
      expectedCode := CODE_ERR_AACA_RL_KERNEL }
  , { name := "reject_rl_safety_floor_violation"
      actualCode := validateRlPolicySafetyC 1_000_000 800_000 950_000 750_000
      expectedCode := CODE_ERR_AACA_RL_SAFETY_FLOOR }
  ]

/-- Anti-vacuidade: envelope de atenção com `value_max_abs < max |value_lower| |value_upper|`
    não satisfaz `AttentionEnvelopeSound`. -/
theorem attention_envelope_rejects_vacuous_max_abs
    (env : AttentionAbstractEnvelope)
    (hvac : env.value_max_abs < max |env.value_lower| |env.value_upper|) :
    ¬ AttentionEnvelopeSound env := by
  intro hsound
  exact not_lt_of_ge hsound.2.2.2.1 hvac

/-- Anti-vacuidade: política RL com `horizon_steps = 0` ou `discounted_safety_bound < 0`
    não satisfaz `RlPolicySafetyInvariant`. -/
theorem rl_policy_rejects_vacuous_horizon_or_negative_bound
    (bound : RlPolicySafetyBound)
    (hvac : bound.horizon_steps = 0 ∨ bound.discounted_safety_bound < 0) :
    ¬ RlPolicySafetyInvariant bound := by
  intro hinv
  rcases hinv with ⟨_, _, _, hH, hB, _, _⟩
  rcases hvac with h0 | hneg
  · omega
  · exact not_lt_of_ge hB hneg

/-- Prova computacional (`decide`) de que todos os vetores determinísticos AACA coincidem. -/
theorem aacaGoldenVectors_all_match :
    aacaGoldenVectors.all (fun v => v.actualCode == v.expectedCode) = true := by
  decide

-- ============================================================================
-- 11. TESTEMUNHAS FECHADAS DE NÃO-VACUIDADE E CONTRAEXEMPLOS EXECUTÁVEIS
-- ============================================================================

/-- Testemunha fechada de não-vacuidade: certificado AACA completo com escopo Seam S2
    válido e `has_vanilla_gap = 1` é aceito com `CODE_OK`. -/
theorem aaca_valid_cert_witness :
    validateAacaScopedCertC canonicalValidScope
      1_000_000 1_200_000 1_000_000 1_250_000
      100_000 900_000 900_000 1_000_000
      100_000 50_000 950_000 100_000
      1_000_000 800_000 950_000 850_000
      1 = CODE_OK := by
  decide

/-- Contraexemplo executável (Seam S2): certificado com `assumptions = []`
    é rejeitado em modo fail-closed com `CODE_ERR_AACA_UNSCOPED_PROOF` (`39`). -/
theorem aaca_unscoped_empty_assumptions_counterexample :
    validateAacaScopedCertC
      { propertyId := "aaca.a_g8.neural_attn_rl.v1"
        assumptions := []
        artifactHash := canonicalValidArtifactHash }
      1_000_000 1_200_000 1_000_000 1_250_000
      100_000 900_000 900_000 1_000_000
      100_000 50_000 950_000 100_000
      1_000_000 800_000 950_000 850_000
      1 = CODE_ERR_AACA_UNSCOPED_PROOF := by
  decide

/-- Contraexemplo executável (AACA-I5): omissão de `vanilla_gap` (`has_vanilla_gap = 0`)
    é rejeitada em modo fail-closed com `CODE_ERR_AACA_VANILLA_GAP_MISSING` (`38`). -/
theorem aaca_missing_vanilla_gap_counterexample :
    validateAacaScopedCertC canonicalValidScope
      1_000_000 1_200_000 1_000_000 1_250_000
      100_000 900_000 900_000 1_000_000
      100_000 50_000 950_000 100_000
      1_000_000 800_000 950_000 850_000
      0 = CODE_ERR_AACA_VANILLA_GAP_MISSING := by
  decide

/-- Contraexemplo executável (TorchLean VJP): violação da cota da regra da cadeia
    é rejeitada com `CODE_ERR_AACA_VJP_LIP` (`33`). -/
theorem aaca_vjp_violation_counterexample :
    validateAacaScopedCertC canonicalValidScope
      1_500_000 1_200_000 1_000_000 1_000_000
      100_000 900_000 900_000 1_000_000
      100_000 50_000 950_000 100_000
      1_000_000 800_000 950_000 850_000
      1 = CODE_ERR_AACA_VJP_LIP := by
  decide

/-- Contraexemplo executável (Atenção): pesos fora do simplex (`990_000 != 1_000_000`)
    são rejeitados com `CODE_ERR_AACA_ATTN_SIMPLEX` (`34`). -/
theorem aaca_attention_simplex_counterexample :
    validateAacaScopedCertC canonicalValidScope
      1_000_000 1_200_000 1_000_000 1_250_000
      100_000 900_000 900_000 990_000
      100_000 50_000 950_000 100_000
      1_000_000 800_000 950_000 850_000
      1 = CODE_ERR_AACA_ATTN_SIMPLEX := by
  decide

/-- Contraexemplo executável (RL): segurança esperada abaixo do piso (`750_000 < 800_000`)
    é rejeitada com `CODE_ERR_AACA_RL_SAFETY_FLOOR` (`37`). -/
theorem aaca_rl_safety_floor_counterexample :
    validateAacaScopedCertC canonicalValidScope
      1_000_000 1_200_000 1_000_000 1_250_000
      100_000 900_000 900_000 1_000_000
      100_000 50_000 950_000 100_000
      1_000_000 800_000 950_000 750_000
      1 = CODE_ERR_AACA_RL_SAFETY_FLOOR := by
  decide

#check @vjp_chain_rule_preservation
#check @vjp_two_stage_composition
#check @attention_convex_envelope_preservation
#check @attention_perturbation_lipschitz_bound
#check @rl_policy_safety_step_preservation
#check @rl_policy_discounted_safety_lower_bound
#check @validateVjpCertC_sound
#check @validateAttentionEnvelopeC_sound
#check @validateRlPolicySafetyC_sound
#check @validateProofScopeC_sound
#check @validateProofScopeC_rejects_empty_assumptions
#check @attention_envelope_rejects_vacuous_max_abs
#check @rl_policy_rejects_vacuous_horizon_or_negative_bound
#check @aacaGoldenVectors_all_match
#check @aaca_valid_cert_witness
#check @aaca_unscoped_empty_assumptions_counterexample
#check @aaca_missing_vanilla_gap_counterexample
#check @aaca_vjp_violation_counterexample
#check @aaca_attention_simplex_counterexample
#check @aaca_rl_safety_floor_counterexample

end AacaFormalVerification
