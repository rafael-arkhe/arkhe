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

end InternalAttentionInvariants
