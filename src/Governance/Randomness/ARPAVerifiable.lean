-- =============================================================================
-- ARPAVerifiable.lean — Contrato formal da integração ARPA Randcast (BLS-TSS)
-- BLOCO 484 — Catedral OS (invariantes: Gap-1, Loopseal-1, Loopseal-2, Ethics-2)
-- API real: eth_getLogs / RandomnessFulfilled(bytes32 indexed, uint256, uint256)
-- Status: VERIFIED (`import Init`, zero `sorry`, zero axiomas customizados).
--
-- Fronteira externa de confiança (pré-condição de infraestrutura, NÃO provada
-- em Lean `Init`):
--   * BLS-TSS: vivacidade e infalsificabilidade da assinatura de limiar (>= f+1
--     partícipes) na rede ARPA Randcast.
-- =============================================================================

import Init

namespace ARPAVerifiable

/- ---------------------------------------------------------------------------
   1. TIPOS DO CONTRATO (espelho de arpa_randcast.c / arpa_integration.py)
---------------------------------------------------------------------------- -/

def UINT256_MAX : Nat := 2 ^ 256 - 1
def SEED53_MOD : Nat := 2 ^ 53
def HIGH53_SHIFT : Nat := 2 ^ 203

structure FulfillmentLog where
  requestId : Nat        -- bytes32 on-chain (modelado como uint256)
  randomness : Nat       -- uint256 on-chain (RandomnessFulfilled.data[0..31])
deriving Repr, BEq

/-- Extração dos 53 bits mais significativos de um `uint256` big-endian:
    espelha `top = arpa_bytes_to_u64(randomness); top >> 11` em `arpa_randcast.c`
    (bytes 0..7 = `r / 2^192`, deslocado 11 bits à direita = `r / 2^203`). -/
def seedBits (r : Nat) : Nat := r / HIGH53_SHIFT

/-- Validador executável de um fulfillment (espelha o guarda de não-nulidade
    de 32 bytes em `arpa_poll_randomness` de `arpa_randcast.c`). -/
def validateFulfillment (l : FulfillmentLog) : Bool :=
  decide (l.requestId ≤ UINT256_MAX) &&
  decide (l.randomness ≤ UINT256_MAX) &&
  decide (l.requestId = 0 ∨ l.randomness > 0)

/- ---------------------------------------------------------------------------
   2. TEOREMAS DE SOLIDEZ SOBRE `validateFulfillment` E `seedBits`
---------------------------------------------------------------------------- -/

/-- Toda requisição servida (`requestId > 0`) aceita pelo validador possui
    aleatoriedade estritamente positiva (`randomness > 0`). -/
theorem bls_tss_delivers_nonzero (l : FulfillmentLog)
    (hv : validateFulfillment l = true)
    (h : l.requestId > 0) :
    l.randomness > 0 := by
  unfold validateFulfillment at hv
  simp only [Bool.and_eq_true, decide_eq_true_eq] at hv
  rcases hv.2 with hzero | hpos
  · omega
  · exact hpos

/-- Todo log validado tem aleatoriedade limitada ao domínio `uint256`. -/
theorem randomness_fits_uint256 (l : FulfillmentLog)
    (hv : validateFulfillment l = true) :
    l.randomness ≤ UINT256_MAX := by
  unfold validateFulfillment at hv
  simp only [Bool.and_eq_true, decide_eq_true_eq] at hv
  exact hv.1.2

/-- Todo log validado tem `requestId` limitado ao domínio `bytes32` (`uint256`). -/
theorem request_id_fits_bytes32 (l : FulfillmentLog)
    (hv : validateFulfillment l = true) :
    l.requestId ≤ UINT256_MAX := by
  unfold validateFulfillment at hv
  simp only [Bool.and_eq_true, decide_eq_true_eq] at hv
  exact hv.1.1

/-- A extração dos 53 bits superiores de qualquer `uint256` cabe estritamente em `2^53`. -/
theorem seed_fits_53_bits (l : FulfillmentLog)
    (hv : validateFulfillment l = true) :
    seedBits l.randomness < SEED53_MOD := by
  have hle : l.randomness ≤ UINT256_MAX := randomness_fits_uint256 l hv
  have hlt : l.randomness < HIGH53_SHIFT * SEED53_MOD := by
    unfold UINT256_MAX HIGH53_SHIFT SEED53_MOD at *
    have hpow : (2 ^ 203 : Nat) * 2 ^ 53 = 2 ^ 256 := by decide
    omega
  unfold seedBits
  exact Nat.div_lt_of_lt_mul hlt

/-- Gap-1: a semente de 53 bits extraída satisfaz `seedBits ≤ 2^53 - 1`. -/
theorem seed_feeds_zeno_not_phi_c (l : FulfillmentLog)
    (hv : validateFulfillment l = true) :
    seedBits l.randomness ≤ SEED53_MOD - 1 := by
  exact Nat.le_sub_one_of_lt (seed_fits_53_bits l hv)

/-- `seedBits` é monotônica: valores maiores de `r` nunca diminuem os 53 bits altos. -/
theorem seedBits_monotone (r1 r2 : Nat) (h : r1 ≤ r2) :
    seedBits r1 ≤ seedBits r2 := by
  unfold seedBits
  exact Nat.div_le_div_right h

/-- Corolário composto: requisição servida validada ⇒ aleatoriedade positiva
    e semente de 53 bits dentro do intervalo `[0, 2^53)`. -/
theorem served_request_validates (l : FulfillmentLog)
    (hv : validateFulfillment l = true)
    (h : l.requestId > 0) :
    l.randomness > 0 ∧ seedBits l.randomness < SEED53_MOD := by
  exact ⟨bls_tss_delivers_nonzero l hv h, seed_fits_53_bits l hv⟩

/- ---------------------------------------------------------------------------
   3. TESTEMUNHA CONSTRUTIVA
---------------------------------------------------------------------------- -/

def sampleFulfillmentLog : FulfillmentLog where
  requestId := 1
  randomness := 0x00000104d814a6765bb19d2433869cb9346aa48762dff4a1b83e189382aa84f0

theorem sample_fulfillment_valid : validateFulfillment sampleFulfillmentLog = true := by
  decide

end ARPAVerifiable
