-- =============================================================================
-- ARPAVerifiable.lean — Contrato formal da integração ARPA Randcast (BLS-TSS)
-- BLOCO 484 — Catedral OS (invariantes: Gap-1, Loopseal-1, Loopseal-2, Ethics-2)
-- API real: eth_getLogs / RandomnessFulfilled(bytes32 indexed, uint256, uint256)
-- Status: VERIFIED (`import Init`, zero `sorry`, zero axiomas customizados).
-- Revisão vetada: nenhuma assinatura no cliente C (read-only); inteiro uint256,
--   não bytes32, no ABI do evento (correção da proposta original).
-- =============================================================================

import Init

namespace ARPAVerifiable

/- ---------------------------------------------------------------------------
   1. TIPOS DO CONTRATO (espelho do integrador arpa_integration.py / .c)
---------------------------------------------------------------------------- -/

structure FulfillmentLog where
  requestId : Nat        -- bytes32 on-chain (modelado como Nat ≤ 2^256-1)
  randomness : Nat       -- uint256 on-chain (RandomnessFulfilled.data[0..31])
  nonzero_when_served : requestId > 0 → randomness > 0
  randomness_le_uint256 : randomness ≤ 2 ^ 256 - 1
  request_id_le_bytes32 : requestId ≤ 2 ^ 256 - 1

/-- Semente de 53 bits derivada deterministicamente dos 53 bits mais significativos
    da aleatoriedade uint256 on-chain (espelhando `top >> 11` em `arpa_randcast.c`). -/
def seedBits (r : Nat) : Nat := r / (2 ^ 203)

/- ---------------------------------------------------------------------------
   2. TESTEMUNHA CONSTRUTIVA E TEOREMAS ARITMÉTICOS
   Nota: garantias externas de protocolo BLS-TSS são documentadas em
   `src/Governance/ASSUMPTIONS.md`.
---------------------------------------------------------------------------- -/

/-- Testemunha construtiva garantindo que `FulfillmentLog` é habitado. -/
def sampleFulfillmentLog : FulfillmentLog where
  requestId := 1
  randomness := 42
  nonzero_when_served := fun _ => by decide
  randomness_le_uint256 := by decide
  request_id_le_bytes32 := by decide

/-- Consequência: semente derivada dos 53 bits altos cabe estritamente em 53 bits. -/
theorem seed_fits_53_bits (l : FulfillmentLog) :
    seedBits l.randomness < 2 ^ 53 := by
  unfold seedBits
  apply Nat.div_lt_of_lt_mul
  have hpow : 2 ^ 203 * 2 ^ 53 = 2 ^ 256 := by
    rw [← Nat.pow_add]
  rw [hpow]
  have hpos : 0 < 2 ^ 256 := Nat.pow_pos (by decide)
  exact Nat.lt_of_le_of_lt l.randomness_le_uint256 (Nat.sub_lt hpos (by decide))

/-- Gap-1: a semente alimenta Zeno/QSP/Tardos e cabe em 53 bits (`≤ 2^53 - 1`),
    provado diretamente pela definição de `seedBits` e pelo limite `uint256`. -/
theorem seed_feeds_zeno_not_phi_c (l : FulfillmentLog) :
    seedBits l.randomness ≤ 2 ^ 53 - 1 :=
  Nat.le_sub_one_of_lt (seed_fits_53_bits l)

/-- Consequência: aleatoriedade não é negativa (Nat — não-negativo por construção). -/
theorem randomness_nonneg (l : FulfillmentLog) : 0 ≤ l.randomness := by
  exact Nat.zero_le l.randomness

/-- Consequência: a semente nunca é negativa. -/
theorem seed_nonneg (l : FulfillmentLog) : 0 ≤ seedBits l.randomness := by
  exact Nat.zero_le (seedBits l.randomness)

/-- Corolário composto: requisição servida (requestId > 0) ⇒ aleatoriedade
    positiva e semente derivável em 53 bits. -/
theorem served_request_validates (l : FulfillmentLog) (h : l.requestId > 0) :
  l.randomness > 0 ∧ seedBits l.randomness < 2 ^ 53 := by
  constructor
  · exact l.nonzero_when_served h
  · exact seed_fits_53_bits l

end ARPAVerifiable