/-
  InternalAttentionInvariants.lean
  SPDX-License-Identifier: MIT
  Selo: ARKHE-INTERNAL-ATTENTION-INVARIANTS-v1.0-2026-12-24

  Biblioteca formal dedicada às invariantes internas de atenção escalada,
  máscara causal, normalização RMSNorm e validação determinística em ponto fixo
  (`UInt64`, escala `1_000_000`) para a invariante `INV-ARKHE-02`.

  Substitui o placeholder 1-par `attention_forward` de `LLM.lean` por
  definições e provas verificadas sobre `ℝ` (Mathlib), com zero `sorry` e
  zero axiomas customizados.
-/
import Mathlib.Data.Real.Basic
import Mathlib.Analysis.Real.Sqrt
import Mathlib.Analysis.SpecialFunctions.ExpDeriv
import Mathlib.Algebra.BigOperators.Group.Finset.Basic
import Mathlib.Algebra.BigOperators.Ring.Finset
import Mathlib.Algebra.Order.BigOperators.Group.Finset
import Mathlib.Data.Matrix.Basic
import Mathlib.Tactic.Linarith
import Mathlib.Tactic.NormNum
import Mathlib.Tactic.Ring
import Mathlib.Tactic.FieldSimp
import AGIKernelParams

open scoped BigOperators

namespace InternalAttentionInvariants

-- ============================================================================
-- 1. CÓDIGOS DETERMINÍSTICOS E PARÂMETROS EM PONTO FIXO (`INV-ARKHE-02`)
-- ============================================================================

def CODE_OK : UInt8 := 0
def CODE_ERR_INTERNAL_OVERFLOW : UInt8 := 32
def CODE_ERR_INTERNAL_SIMPLEX : UInt8 := 34
def CODE_ERR_INTERNAL_ENVELOPE : UInt8 := 35

/-- Escala de ponto fixo (milionésimos, `1_000_000`), alinhada a `AGIKernelParams`. -/
def SCALE_U64 : UInt64 := AGIKernelParams.SCALE_U64

/-- Teto seguro de ponto fixo contra overflow aritmético em `UInt64`. -/
def MAX_SAFE_FIXED_U64 : UInt64 := AGIKernelParams.MAX_SAFE_FIXED_U64

/-- Verifica se um valor de ponto fixo está dentro do teto seguro. -/
@[inline]
def isSafeFixed (x : UInt64) : Bool :=
  x ≤ MAX_SAFE_FIXED_U64

/-- Decodifica um valor de ponto fixo `UInt64` (escala `1_000_000`) para `ℝ`. -/
noncomputable def decodeFixed (x : UInt64) : ℝ :=
  (x.toNat : ℝ) / (AGIKernelParams.SCALE_NAT : ℝ)

-- ============================================================================
-- 2. INTERFACE FORMAL CONTÍNUA: SOFTMAX, MÁSCARA CAUSAL, ATENÇÃO E RMSNORM
-- ============================================================================

/-- Predicado de pertinência de pesos `w : Fin n → ℝ` ao simplex probabilístico. -/
def SimplexWeights {n : ℕ} (w : Fin n → ℝ) : Prop :=
  (∀ j : Fin n, 0 ≤ w j) ∧ (∑ j : Fin n, w j = 1)

/-- Softmax exato sobre `ℝ` para um vetor de logits `Fin n → ℝ`. -/
noncomputable def softmax {n : ℕ} (logits : Fin n → ℝ) (i : Fin n) : ℝ :=
  Real.exp (logits i) / ∑ j : Fin n, Real.exp (logits j)

/-- Máscara causal booleana: permite atenção apenas para posições `j ≤ i`. -/
@[inline]
def causalMask {T : ℕ} (i j : Fin T) : Bool :=
  decide (j.val ≤ i.val)

/-- Pesos de atenção causal normalizados via softmax sobre o prefixo `j ≤ i`.
    Para toda posição futura (`i < j`), o peso é exatamente `0`. -/
noncomputable def causalSoftmax {T : ℕ} (scores : Fin T → Fin T → ℝ) (i j : Fin T) : ℝ :=
  if j.val ≤ i.val then
    Real.exp (scores i j) /
      ∑ k ∈ Finset.univ.filter (fun k : Fin T => k.val ≤ i.val), Real.exp (scores i k)
  else
    0

/-- Saída escalar de atenção causal na posição `i` como combinação convexa dos valores `V`. -/
noncomputable def causalAttentionOutput {T : ℕ}
    (scores : Fin T → Fin T → ℝ) (values : Fin T → ℝ) (i : Fin T) : ℝ :=
  ∑ j : Fin T, causalSoftmax scores i j * values j

/-- Normalização RMSNorm (sem epsilon aditivo) sobre `ℝ`:
    `x_i / sqrt((1/d) * ∑_j x_j^2)`. -/
noncomputable def rmsnorm {d : ℕ} (x : Fin d → ℝ) (i : Fin d) : ℝ :=
  x i / Real.sqrt ((∑ j : Fin d, (x j) ^ 2) / (d : ℝ))

/-- Cabeça de atenção causal multi-token tipada por projeções `W_q`, `W_k`, `W_v`. -/
structure CausalAttentionHead (d_model d_k : ℕ) where
  W_q : Matrix (Fin d_k) (Fin d_model) ℝ
  W_k : Matrix (Fin d_k) (Fin d_model) ℝ
  W_v : Matrix (Fin d_k) (Fin d_model) ℝ

-- ============================================================================
-- 3. INTERFACE DE VALIDAÇÃO EM PONTO FIXO E VETORES GOLDEN DETERMINÍSTICOS
-- ============================================================================

/-- Vetor golden determinístico para paridade cross-language Lean ↔ Python (`INV-ARKHE-02`). -/
structure InternalAttentionGoldenVector where
  name : String
  actualCode : UInt8
  expectedCode : UInt8
  deriving DecidableEq, Repr

/-- Validador computável em ponto fixo (escala `1_000_000`) das invariantes internas de atenção:
    - `weights_sum_e6 == 1_000_000` (simplex probabilístico);
    - `future_mass_e6 == 0` (máscara causal sem vazamento do futuro);
    - `val_lo_e6 ≤ out_e6 ≤ val_hi_e6` (saída no envelope convexo dos valores). -/
def validateInternalAttentionFixedC
    (weights_sum_e6 future_mass_e6 val_lo_e6 val_hi_e6 out_e6 : UInt64) : UInt8 :=
  if !(isSafeFixed weights_sum_e6 && isSafeFixed future_mass_e6 &&
       isSafeFixed val_lo_e6 && isSafeFixed val_hi_e6 &&
       isSafeFixed out_e6) then
    CODE_ERR_INTERNAL_OVERFLOW
  else if weights_sum_e6 != SCALE_U64 then
    CODE_ERR_INTERNAL_SIMPLEX
  else if future_mass_e6 != 0 then
    CODE_ERR_INTERNAL_ENVELOPE
  else if !(val_lo_e6 ≤ out_e6 && out_e6 ≤ val_hi_e6) then
    CODE_ERR_INTERNAL_ENVELOPE
  else
    CODE_OK

/-- Validador computável em ponto fixo da invariância de escala positiva da RMSNorm. -/
def validateRmsNormScaleFixedC
    (scale_e6 norm_in_e6 norm_out_e6 : UInt64) : UInt8 :=
  if !(isSafeFixed scale_e6 && isSafeFixed norm_in_e6 && isSafeFixed norm_out_e6) then
    CODE_ERR_INTERNAL_OVERFLOW
  else if scale_e6 == 0 || norm_in_e6 != norm_out_e6 then
    CODE_ERR_INTERNAL_ENVELOPE
  else
    CODE_OK

-- ============================================================================
-- 4. PROVAS FORMAIS DAS INVARIANTES INTERNAS DE ATENÇÃO (`INV-ARKHE-02`)
-- ============================================================================

/-- O denominador de `softmax` é estritamente positivo quando `0 < n`. -/
private theorem softmax_denom_pos {n : ℕ} (hn : 0 < n) (logits : Fin n → ℝ) :
    0 < ∑ j : Fin n, Real.exp (logits j) := by
  refine Finset.sum_pos (fun j _ => Real.exp_pos (logits j)) ?_
  exact ⟨⟨0, hn⟩, Finset.mem_univ _⟩

/-- Teorema 1: Os pesos produzidos por `softmax` pertencem ao simplex probabilístico
    (`w_i ≥ 0` e `∑_i w_i = 1`) para toda dimensão `n > 0`. -/
theorem softmax_weights_simplex {n : ℕ} (hn : 0 < n) (logits : Fin n → ℝ) :
    SimplexWeights (softmax logits) := by
  have hZ : 0 < ∑ j : Fin n, Real.exp (logits j) := softmax_denom_pos hn logits
  constructor
  · intro i
    unfold softmax
    exact div_nonneg (le_of_lt (Real.exp_pos (logits i))) (le_of_lt hZ)
  · unfold softmax
    simp_rw [div_eq_mul_inv]
    rw [← Finset.sum_mul, mul_inv_cancel₀ (ne_of_gt hZ)]

/-- Teorema 2: `softmax` é estritamente invariante a translação uniforme `logits j + c`
    (base formal para a estabilidade numérica do truque `max`-subtraction). -/
theorem softmax_shift_invariant {n : ℕ} (logits : Fin n → ℝ) (c : ℝ) (i : Fin n) :
    softmax (fun j => logits j + c) i = softmax logits i := by
  unfold softmax
  have hsum :
      (∑ j : Fin n, Real.exp (logits j + c)) =
      (∑ j : Fin n, Real.exp (logits j)) * Real.exp c := by
    rw [Finset.sum_mul]
    refine Finset.sum_congr rfl (fun j _ => Real.exp_add (logits j) c)
  rw [Real.exp_add (logits i) c, hsum]
  exact mul_div_mul_right _ _ (Real.exp_ne_zero c)

/-- Teorema 3: A máscara causal zera estritamente toda atenção para posições futuras (`i < j`). -/
theorem causal_mask_zero_future {T : ℕ} (scores : Fin T → Fin T → ℝ)
    (i j : Fin T) (hfuture : i.val < j.val) :
    causalSoftmax scores i j = 0 := by
  unfold causalSoftmax
  have hnot : ¬ (j.val ≤ i.val) := Nat.not_le.mpr hfuture
  rw [if_neg hnot]

/-- Lema auxiliar: Para qualquer posição `i : Fin T`, a distribuição `causalSoftmax scores i`
    pertence ao simplex probabilístico (pois o prefixo `j ≤ i` contém ao menos `i`). -/
theorem causalSoftmax_simplex {T : ℕ} (scores : Fin T → Fin T → ℝ) (i : Fin T) :
    SimplexWeights (causalSoftmax scores i) := by
  let S : Finset (Fin T) := Finset.univ.filter (fun k : Fin T => k.val ≤ i.val)
  have hiS : i ∈ S := Finset.mem_filter.mpr ⟨Finset.mem_univ i, le_rfl⟩
  have hZ : 0 < ∑ k ∈ S, Real.exp (scores i k) :=
    Finset.sum_pos (fun k _ => Real.exp_pos (scores i k)) ⟨i, hiS⟩
  constructor
  · intro j
    unfold causalSoftmax
    split_ifs with hle
    · exact div_nonneg (le_of_lt (Real.exp_pos (scores i j))) (le_of_lt hZ)
    · exact le_rfl
  · unfold causalSoftmax
    change (∑ j : Fin T, if j.val ≤ i.val then Real.exp (scores i j) / ∑ k ∈ S, Real.exp (scores i k) else 0) = 1
    rw [← Finset.sum_filter]
    change (∑ j ∈ S, Real.exp (scores i j) / ∑ k ∈ S, Real.exp (scores i k)) = 1
    simp_rw [div_eq_mul_inv]
    rw [← Finset.sum_mul, mul_inv_cancel₀ (ne_of_gt hZ)]

/-- Teorema 4: A saída de atenção causal na posição `i` permanece estritamente contida
    no envelope convexo `[lo, hi]` dos valores passados e presentes (`j ≤ i`). -/
theorem causal_attention_in_convex_envelope {T : ℕ}
    (scores : Fin T → Fin T → ℝ) (values : Fin T → ℝ)
    (lo hi : ℝ) (i : Fin T)
    (hV : ∀ j : Fin T, j.val ≤ i.val → lo ≤ values j ∧ values j ≤ hi) :
    lo ≤ causalAttentionOutput scores values i ∧
    causalAttentionOutput scores values i ≤ hi := by
  have hsimplex := causalSoftmax_simplex scores i
  rcases hsimplex with ⟨hw0, hwsum⟩
  unfold causalAttentionOutput
  constructor
  · have hsum_lo :
        ∑ j : Fin T, causalSoftmax scores i j * lo ≤
        ∑ j : Fin T, causalSoftmax scores i j * values j := by
      refine Finset.sum_le_sum (fun j _ => ?_)
      by_cases hle : j.val ≤ i.val
      · exact mul_le_mul_of_nonneg_left (hV j hle).1 (hw0 j)
      · have hzero : causalSoftmax scores i j = 0 :=
          causal_mask_zero_future scores i j (Nat.lt_of_not_ge hle)
        rw [hzero, zero_mul, zero_mul]
    have hfactor :
        ∑ j : Fin T, causalSoftmax scores i j * lo =
        (∑ j : Fin T, causalSoftmax scores i j) * lo := by
      rw [← Finset.sum_mul]
    rw [hfactor, hwsum, one_mul] at hsum_lo
    exact hsum_lo
  · have hsum_hi :
        ∑ j : Fin T, causalSoftmax scores i j * values j ≤
        ∑ j : Fin T, causalSoftmax scores i j * hi := by
      refine Finset.sum_le_sum (fun j _ => ?_)
      by_cases hle : j.val ≤ i.val
      · exact mul_le_mul_of_nonneg_left (hV j hle).2 (hw0 j)
      · have hzero : causalSoftmax scores i j = 0 :=
          causal_mask_zero_future scores i j (Nat.lt_of_not_ge hle)
        rw [hzero, zero_mul, zero_mul]
    have hfactor :
        ∑ j : Fin T, causalSoftmax scores i j * hi =
        (∑ j : Fin T, causalSoftmax scores i j) * hi := by
      rw [← Finset.sum_mul]
    rw [hfactor, hwsum, one_mul] at hsum_hi
    exact hsum_hi

/-- Teorema auxiliar 5: `rmsnorm` é invariante a reescalonamento positivo `c * x` (`c > 0`). -/
theorem rmsnorm_scale_invariance {d : ℕ} (x : Fin d → ℝ) (c : ℝ) (hc : 0 < c) (i : Fin d) :
    rmsnorm (fun j => c * x j) i = rmsnorm x i := by
  unfold rmsnorm
  have hsum : (∑ j : Fin d, (c * x j) ^ 2) = c ^ 2 * ∑ j : Fin d, (x j) ^ 2 := by
    rw [Finset.mul_sum]
    refine Finset.sum_congr rfl (fun j _ => by ring)
  have hdiv : (c ^ 2 * ∑ j : Fin d, (x j) ^ 2) / (d : ℝ) =
      c ^ 2 * ((∑ j : Fin d, (x j) ^ 2) / (d : ℝ)) := mul_div_assoc _ _ _
  rw [hsum, hdiv, Real.sqrt_mul (sq_nonneg c), Real.sqrt_sq (le_of_lt hc)]
  exact mul_div_mul_left _ _ (ne_of_gt hc)

-- ============================================================================
-- 5. CORREÇÃO EM PONTO FIXO, VETORES GOLDEN E TESTEMUNHAS ANTI-VACUIDADE
-- ============================================================================

private theorem scale_nat_pos : (0 : ℝ) < (AGIKernelParams.SCALE_NAT : ℝ) := by
  unfold AGIKernelParams.SCALE_NAT; norm_num

private theorem u64_le_imp_decode_le (a b : UInt64) (h : a ≤ b) :
    decodeFixed a ≤ decodeFixed b := by
  unfold decodeFixed
  exact div_le_div_of_nonneg_right (Nat.cast_le.mpr h) (le_of_lt scale_nat_pos)

/-- Teorema de correção do validador em ponto fixo:
    `validateInternalAttentionFixedC ... = CODE_OK` implica massa no simplex `= 1`,
    massa futura `= 0` e saída no envelope convexo `[val_lo, val_hi]` em `ℝ`. -/
theorem validateInternalAttentionFixedC_sound
    (weights_sum_e6 future_mass_e6 val_lo_e6 val_hi_e6 out_e6 : UInt64)
    (h : validateInternalAttentionFixedC
      weights_sum_e6 future_mass_e6 val_lo_e6 val_hi_e6 out_e6 = CODE_OK) :
    decodeFixed weights_sum_e6 = 1 ∧
    decodeFixed future_mass_e6 = 0 ∧
    decodeFixed val_lo_e6 ≤ decodeFixed out_e6 ∧
    decodeFixed out_e6 ≤ decodeFixed val_hi_e6 := by
  unfold validateInternalAttentionFixedC at h
  split_ifs at h with h1 h2 h3 h4
  · exact absurd h (by decide)
  · exact absurd h (by decide)
  · exact absurd h (by decide)
  · exact absurd h (by decide)
  · have hsum_eq : weights_sum_e6 = SCALE_U64 := by
      have hne : ¬ (weights_sum_e6 != SCALE_U64) = true := h2
      simpa [bne_iff_ne] using hne
    have hfut_eq : future_mass_e6 = 0 := by
      have hne : ¬ (future_mass_e6 != 0) = true := h3
      simpa [bne_iff_ne] using hne
    have h4' : (decide (val_lo_e6 ≤ out_e6) && decide (out_e6 ≤ val_hi_e6)) = true := by
      cases hb : (decide (val_lo_e6 ≤ out_e6) && decide (out_e6 ≤ val_hi_e6))
      · exfalso; apply h4; simp [hb]
      · rfl
    simp only [Bool.and_eq_true, decide_eq_true_eq] at h4'
    refine ⟨?_, ?_, u64_le_imp_decode_le _ _ h4'.1, u64_le_imp_decode_le _ _ h4'.2⟩
    · rw [hsum_eq]
      have hscale : SCALE_U64.toNat = AGIKernelParams.SCALE_NAT := by decide
      unfold decodeFixed
      rw [hscale, div_self (ne_of_gt scale_nat_pos)]
    · rw [hfut_eq]
      unfold decodeFixed
      simp

/-- Conjunto determinístico de vetores golden consumido por `aaca_formal_bridge.py` (`INV-ARKHE-02`). -/
def internalAttentionGoldenVectors : List InternalAttentionGoldenVector :=
  [ { name := "valid_causal_attention_simplex_and_envelope"
      actualCode := validateInternalAttentionFixedC 1_000_000 0 100_000 900_000 500_000
      expectedCode := CODE_OK }
  , { name := "reject_internal_attention_non_simplex"
      actualCode := validateInternalAttentionFixedC 990_000 0 100_000 900_000 500_000
      expectedCode := CODE_ERR_INTERNAL_SIMPLEX }
  , { name := "reject_internal_attention_future_leak"
      actualCode := validateInternalAttentionFixedC 1_000_000 1 100_000 900_000 500_000
      expectedCode := CODE_ERR_INTERNAL_ENVELOPE }
  , { name := "reject_internal_attention_envelope_breach_upper"
      actualCode := validateInternalAttentionFixedC 1_000_000 0 100_000 900_000 950_000
      expectedCode := CODE_ERR_INTERNAL_ENVELOPE }
  , { name := "reject_internal_attention_envelope_breach_lower"
      actualCode := validateInternalAttentionFixedC 1_000_000 0 100_000 900_000 50_000
      expectedCode := CODE_ERR_INTERNAL_ENVELOPE }
  , { name := "reject_internal_attention_overflow"
      actualCode := validateInternalAttentionFixedC 1_000_000_000_001 0 100_000 900_000 500_000
      expectedCode := CODE_ERR_INTERNAL_OVERFLOW }
  ]

/-- Prova computacional (`decide`) de que todos os vetores golden coincidem. -/
theorem internalAttentionGoldenVectors_all_match :
    internalAttentionGoldenVectors.all (fun v => v.actualCode == v.expectedCode) = true := by
  decide

/-- Testemunha fechada de não-vacuidade: vetor válido de atenção causal é aceito com `CODE_OK`. -/
theorem internal_attention_valid_witness :
    validateInternalAttentionFixedC 1_000_000 0 100_000 900_000 500_000 = CODE_OK := by
  decide

/-- Contraexemplo executável: pesos fora do simplex são rejeitados com `CODE_ERR_INTERNAL_SIMPLEX`. -/
theorem internal_attention_non_simplex_counterexample :
    validateInternalAttentionFixedC 990_000 0 100_000 900_000 500_000 = CODE_ERR_INTERNAL_SIMPLEX := by
  decide

/-- Contraexemplo executável: massa não-nula em token futuro é rejeitada com `CODE_ERR_INTERNAL_ENVELOPE`. -/
theorem internal_attention_future_leak_counterexample :
    validateInternalAttentionFixedC 1_000_000 1 100_000 900_000 500_000 = CODE_ERR_INTERNAL_ENVELOPE := by
  decide

/-- Contraexemplo executável: saída fora do envelope convexo é rejeitada com `CODE_ERR_INTERNAL_ENVELOPE`. -/
theorem internal_attention_envelope_breach_counterexample :
    validateInternalAttentionFixedC 1_000_000 0 100_000 900_000 950_000 = CODE_ERR_INTERNAL_ENVELOPE := by
  decide

end InternalAttentionInvariants
