-- =============================================================================
-- ARPAVerifiable.lean — Contrato formal executável da integração ARPA Randcast
-- BLOCO 484 — Catedral OS (invariantes: Gap-1, Loopseal-1, Loopseal-2, Ethics-2)
-- API real: eth_getLogs / RandomnessFulfilled(bytes32 indexed, uint256, uint256)
-- Status: VERIFIED (`import Init`, zero `sorry`, zero axiomas customizados,
--   zero campos `Prop` embutidos).
-- =============================================================================

import Init

namespace ARPAVerifiable

/- ---------------------------------------------------------------------------
   1. TIPOS DO CONTRATO (dados puros, sem campos Prop embutidos)
---------------------------------------------------------------------------- -/

def UINT256_MAX : Nat := 2 ^ 256 - 1
def SEED53_MOD : Nat := 2 ^ 53
def HIGH53_SHIFT : Nat := 2 ^ 203

structure FulfillmentLog where
  requestId : Nat   -- bytes32 on-chain (0 ≤ requestId ≤ 2^256 - 1)
  randomness : Nat  -- uint256 on-chain (RandomnessFulfilled.data[0..31])
deriving DecidableEq, Repr

/-- Predicado formal de fulfillment válido: limites uint256 e não-nulidade
    quando a requisição é ativa (requestId > 0 ⇒ randomness > 0). -/
def ValidFulfillment (l : FulfillmentLog) : Prop :=
  l.requestId ≤ 2 ^ 256 - 1 ∧
  l.randomness ≤ 2 ^ 256 - 1 ∧
  (l.requestId > 0 → l.randomness > 0)

/-- Semente de 53 bits derivada dos 53 bits MAIS SIGNIFICATIVOS do uint256
    on-chain (`bytes[0..7]` big-endian >> 11, isto é, `r / 2^203` para `r < 2^256`). -/
def seedBits (r : Nat) : Nat :=
  (r / 2 ^ 203) % (2 ^ 53)

/- ---------------------------------------------------------------------------
   2. VALIDADORES EXECUTÁVEIS E PONTOS DE ENTRADA C (`@[export]`)
---------------------------------------------------------------------------- -/

def validateFulfillment (l : FulfillmentLog) : Bool :=
  decide (l.requestId ≤ 2 ^ 256 - 1) &&
  decide (l.randomness ≤ 2 ^ 256 - 1) &&
  (decide (l.requestId = 0) || decide (l.randomness > 0))

/-- Valida um fulfillment ARPA a partir dos 4 limbs big-endian de 64 bits de
    `requestId` e `randomness`: se `requestId != 0`, exige `randomness != 0`. -/
@[export arkhe_arpa_validate_fulfillment]
def validateFulfillmentC
    (req0 req1 req2 req3 : UInt64)
    (rnd0 rnd1 rnd2 rnd3 : UInt64) : Bool :=
  let reqNonZero := (req0 != 0) || (req1 != 0) || (req2 != 0) || (req3 != 0)
  let rndNonZero := (rnd0 != 0) || (rnd1 != 0) || (rnd2 != 0) || (rnd3 != 0)
  (!reqNonZero) || rndNonZero

/-- Extrai os 53 bits mais significativos da palavra superior de 64 bits
    (`bytes[0..7]` big-endian), espelhando `top >> 11` em `arpa_randcast.c`. -/
@[export arkhe_arpa_seed_bits]
def seedBitsFromTop64 (top : UInt64) : UInt64 :=
  top >>> 11

/- ---------------------------------------------------------------------------
   3. TEOREMAS DE CORREÇÃO (SOUNDNESS) E GARANTIAS DO CONTRATO
---------------------------------------------------------------------------- -/

theorem validateFulfillment_sound (l : FulfillmentLog) :
    validateFulfillment l = true ↔ ValidFulfillment l := by
  unfold validateFulfillment ValidFulfillment
  simp only [Bool.and_eq_true, Bool.or_eq_true, decide_eq_true_eq, and_assoc]
  constructor
  · rintro ⟨hreq, hrnd, hnz⟩
    refine ⟨hreq, hrnd, fun hpos => ?_⟩
    rcases hnz with hzero | hgt
    · exact False.elim (Nat.ne_of_gt hpos hzero)
    · exact hgt
  · rintro ⟨hreq, hrnd, hnz⟩
    refine ⟨hreq, hrnd, ?_⟩
    cases Nat.eq_zero_or_pos l.requestId with
    | inl h0 => exact Or.inl h0
    | inr hpos => exact Or.inr (hnz hpos)

theorem validateFulfillmentC_sound
    (req0 req1 req2 req3 rnd0 rnd1 rnd2 rnd3 : UInt64) :
    validateFulfillmentC req0 req1 req2 req3 rnd0 rnd1 rnd2 rnd3 = true ↔
      ((req0 ≠ 0 ∨ req1 ≠ 0 ∨ req2 ≠ 0 ∨ req3 ≠ 0) →
       (rnd0 ≠ 0 ∨ rnd1 ≠ 0 ∨ rnd2 ≠ 0 ∨ rnd3 ≠ 0)) := by
  unfold validateFulfillmentC
  simp only [Bool.or_eq_true, Bool.not_eq_true', Bool.or_eq_false_iff,
    bne_iff_ne, bne_eq_false_iff_eq, ne_eq]
  constructor
  · intro h hreq
    rcases h with hzero | hrnd
    · rcases hzero with ⟨⟨⟨h0, h1⟩, h2⟩, h3⟩
      rcases hreq with hr | hr | hr | hr
      · exact False.elim (hr h0)
      · exact False.elim (hr h1)
      · exact False.elim (hr h2)
      · exact False.elim (hr h3)
    · rcases hrnd with ((h0 | h1) | h2) | h3
      · exact Or.inl h0
      · exact Or.inr (Or.inl h1)
      · exact Or.inr (Or.inr (Or.inl h2))
      · exact Or.inr (Or.inr (Or.inr h3))
  · intro h
    by_cases h0 : req0 = 0
    · by_cases h1 : req1 = 0
      · by_cases h2 : req2 = 0
        · by_cases h3 : req3 = 0
          · exact Or.inl ⟨⟨⟨h0, h1⟩, h2⟩, h3⟩
          · rcases h (Or.inr (Or.inr (Or.inr h3))) with r0 | r1 | r2 | r3
            · exact Or.inr (Or.inl (Or.inl (Or.inl r0)))
            · exact Or.inr (Or.inl (Or.inl (Or.inr r1)))
            · exact Or.inr (Or.inl (Or.inr r2))
            · exact Or.inr (Or.inr r3)
        · rcases h (Or.inr (Or.inr (Or.inl h2))) with r0 | r1 | r2 | r3
          · exact Or.inr (Or.inl (Or.inl (Or.inl r0)))
          · exact Or.inr (Or.inl (Or.inl (Or.inr r1)))
          · exact Or.inr (Or.inl (Or.inr r2))
          · exact Or.inr (Or.inr r3)
      · rcases h (Or.inr (Or.inl h1)) with r0 | r1 | r2 | r3
        · exact Or.inr (Or.inl (Or.inl (Or.inl r0)))
        · exact Or.inr (Or.inl (Or.inl (Or.inr r1)))
        · exact Or.inr (Or.inl (Or.inr r2))
        · exact Or.inr (Or.inr r3)
    · rcases h (Or.inl h0) with r0 | r1 | r2 | r3
      · exact Or.inr (Or.inl (Or.inl (Or.inl r0)))
      · exact Or.inr (Or.inl (Or.inl (Or.inr r1)))
      · exact Or.inr (Or.inl (Or.inr r2))
      · exact Or.inr (Or.inr r3)

/-- Gap-1: a semente de 53 bits derivada de `top >>> 11` sempre cabe em 53 bits (`< 2^53`). -/
theorem seedBitsFromTop64_lt (top : UInt64) :
    (seedBitsFromTop64 top).toNat < 2 ^ 53 := by
  have htop : top.toNat < 2 ^ 64 := top.toBitVec.isLt
  have hshift : (seedBitsFromTop64 top).toNat = top.toNat / 2 ^ 11 := by
    simp [seedBitsFromTop64, UInt64.toNat_shiftRight, Nat.shiftRight_eq_div_pow]
  rw [hshift]
  omega

theorem seedBitsFromTop64_le (top : UInt64) :
    (seedBitsFromTop64 top).toNat ≤ 2 ^ 53 - 1 :=
  Nat.le_sub_one_of_lt (seedBitsFromTop64_lt top)

/-- Gap-1: `seedBits` sobre qualquer uint256 cabe em 53 bits (`≤ 2^53 - 1`). -/
theorem seed_feeds_zeno_not_phi_c (l : FulfillmentLog) :
    seedBits l.randomness ≤ 2 ^ 53 - 1 := by
  unfold seedBits
  exact Nat.le_sub_one_of_lt (Nat.mod_lt _ (by decide))

theorem seed_fits_53_bits (l : FulfillmentLog) :
    seedBits l.randomness < 2 ^ 53 := by
  unfold seedBits
  exact Nat.mod_lt _ (by decide)

/-- Equivalência entre `seedBits r` (sobre uint256) e `seedBitsFromTop64`
    aplicado aos 64 bits mais significativos `r / 2^192`. -/
theorem seed_bits_matches_top64 (r : Nat) (hr : r < 2 ^ 256) :
    seedBits r = (seedBitsFromTop64 (UInt64.ofNat (r / 2 ^ 192))).toNat := by
  unfold seedBits seedBitsFromTop64
  have htop : r / 2 ^ 192 < 2 ^ 64 := by omega
  have hof : (UInt64.ofNat (r / 2 ^ 192)).toNat = r / 2 ^ 192 := by
    simp [Nat.mod_eq_of_lt htop]
  rw [UInt64.toNat_shiftRight, hof]
  have hmod11 : (11 : UInt64).toNat % 64 = 11 := by decide
  rw [hmod11, Nat.shiftRight_eq_div_pow, Nat.div_div_eq_div_mul]
  have hlt : r / (2 ^ 192 * 2 ^ 11) < 2 ^ 53 := by omega
  have hpow : 2 ^ 192 * 2 ^ 11 = 2 ^ 203 := by decide
  rw [hpow] at hlt ⊢
  exact Nat.mod_eq_of_lt hlt

/-- BLS-TSS: todo fulfillment validado com `requestId > 0` entrega `randomness > 0`. -/
theorem bls_tss_delivers_nonzero (l : FulfillmentLog)
    (hv : validateFulfillment l = true) (h : l.requestId > 0) :
    l.randomness > 0 :=
  ((validateFulfillment_sound l).mp hv).2.2 h

theorem randomness_fits_uint256 (l : FulfillmentLog) (hv : validateFulfillment l = true) :
    l.randomness ≤ 2 ^ 256 - 1 :=
  ((validateFulfillment_sound l).mp hv).2.1

theorem request_id_fits_bytes32 (l : FulfillmentLog) (hv : validateFulfillment l = true) :
    l.requestId ≤ 2 ^ 256 - 1 :=
  ((validateFulfillment_sound l).mp hv).1

theorem served_request_validates (l : FulfillmentLog)
    (hv : validateFulfillment l = true) (h : l.requestId > 0) :
    l.randomness > 0 ∧ seedBits l.randomness < 2 ^ 53 :=
  ⟨bls_tss_delivers_nonzero l hv h, seed_fits_53_bits l⟩

/-- Testemunha construtiva validada executavelmente. -/
def sampleFulfillmentLog : FulfillmentLog :=
  { requestId := 1, randomness := 42 }

theorem sample_fulfillment_valid : validateFulfillment sampleFulfillmentLog = true := by
  decide

end ARPAVerifiable
