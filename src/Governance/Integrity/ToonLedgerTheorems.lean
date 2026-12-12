import Init

/-!
# BLOCO 509 — Consolidação Final (v69)
Contrato formal executável do Ledger de TOONs (`toon_ledger.py`): cadeia de hashes
append-only (tail-append), tamper-evidente.
* Modelo `Init`-only, zero `sorry`, zero axiomas customizados, zero campos `Prop` embutidos.
* Primitivas criptográficas (SHA-256) permanecem em Python e passam digests de 256 bits
  (4 limbs `UInt64` big-endian) aos validadores compilados em Lean 4 via `@[export]`.
-/

structure Hash256 where
  h0 : UInt64
  h1 : UInt64
  h2 : UInt64
  h3 : UInt64
deriving DecidableEq, Repr

def Hash256.zero : Hash256 := ⟨0, 0, 0, 0⟩

def Hash256.beq (a b : Hash256) : Bool :=
  a.h0 == b.h0 && a.h1 == b.h1 && a.h2 == b.h2 && a.h3 == b.h3

theorem Hash256.beq_eq_true_iff (a b : Hash256) :
    Hash256.beq a b = true ↔ a = b := by
  cases a with
  | mk a0 a1 a2 a3 =>
    cases b with
    | mk b0 b1 b2 b3 =>
      simp [Hash256.beq, Bool.and_eq_true, beq_iff_eq, and_assoc]

structure ToonBlock where
  height : Nat
  prev_hash : Hash256
  block_hash : Hash256
  record_content : String
deriving DecidableEq, Repr

structure ToonLedger where
  blocks : List ToonBlock
deriving Repr

/-- Relação de encadeamento entre blocos adjacentes (ordem cronológica cabeça → cauda). -/
def Linked (a b : ToonBlock) : Prop :=
  b.prev_hash = a.block_hash ∧ b.height = a.height + 1

/-- Cadeia verificada em ordem crescente de altura (tail-append). -/
def ChainVerified : List ToonBlock → Prop
  | [] => True
  | [_] => True
  | a :: b :: rest => Linked a b ∧ ChainVerified (b :: rest)

/-- Inclusão append-only na cauda da cadeia (espelha `self.chain.append(block)`). -/
def appendBlock (l : ToonLedger) (b : ToonBlock) : ToonLedger :=
  { blocks := l.blocks ++ [b] }

/- ---------------------------------------------------------------------------
   1. VALIDADORES EXECUTÁVEIS E DECIDÍVEIS
---------------------------------------------------------------------------- -/

def validateGenesis (b : ToonBlock) (expected_hash : Hash256) : Bool :=
  (b.height == 0) && Hash256.beq b.prev_hash Hash256.zero && Hash256.beq b.block_hash expected_hash

def validateLink (a b : ToonBlock) : Bool :=
  Hash256.beq b.prev_hash a.block_hash && (b.height == a.height + 1)

def validateChain : List ToonBlock → Bool
  | [] => true
  | [_] => true
  | a :: b :: rest => validateLink a b && validateChain (b :: rest)

/- ---------------------------------------------------------------------------
   2. PONTOS DE ENTRADA C (`@[export]`) — ABI escalar sem alocação
---------------------------------------------------------------------------- -/

/-- Valida o bloco gênesis: altura 0, prev_hash nulo e block_hash == expected_hash. -/
@[export arkhe_toon_validate_genesis]
def validateGenesisC
    (height : UInt64)
    (prev0 prev1 prev2 prev3 : UInt64)
    (bh0 bh1 bh2 bh3 : UInt64)
    (exp0 exp1 exp2 exp3 : UInt64) : Bool :=
  let prevH : Hash256 := ⟨prev0, prev1, prev2, prev3⟩
  let blockH : Hash256 := ⟨bh0, bh1, bh2, bh3⟩
  let expH : Hash256 := ⟨exp0, exp1, exp2, exp3⟩
  (height == 0) && Hash256.beq prevH Hash256.zero && Hash256.beq blockH expH

/-- Valida transição de bloco adjacente e integridade do hash calculado (sem overflow em UInt64). -/
@[export arkhe_toon_validate_link]
def validateLinkC
    (prev_height curr_height : UInt64)
    (prev_bh0 prev_bh1 prev_bh2 prev_bh3 : UInt64)
    (curr_prev0 curr_prev1 curr_prev2 curr_prev3 : UInt64)
    (curr_bh0 curr_bh1 curr_bh2 curr_bh3 : UInt64)
    (exp0 exp1 exp2 exp3 : UInt64) : Bool :=
  let prevBH : Hash256 := ⟨prev_bh0, prev_bh1, prev_bh2, prev_bh3⟩
  let currPrev : Hash256 := ⟨curr_prev0, curr_prev1, curr_prev2, curr_prev3⟩
  let currBH : Hash256 := ⟨curr_bh0, curr_bh1, curr_bh2, curr_bh3⟩
  let expH : Hash256 := ⟨exp0, exp1, exp2, exp3⟩
  (prev_height < curr_height) &&
  (curr_height - prev_height == 1) &&
  Hash256.beq currPrev prevBH &&
  Hash256.beq currBH expH

/-- Valida integridade de um único bloco contra o hash SHA-256 esperado. -/
@[export arkhe_toon_validate_block_hash]
def validateBlockHashC
    (bh0 bh1 bh2 bh3 : UInt64)
    (exp0 exp1 exp2 exp3 : UInt64) : Bool :=
  Hash256.beq ⟨bh0, bh1, bh2, bh3⟩ ⟨exp0, exp1, exp2, exp3⟩

/- ---------------------------------------------------------------------------
   3. TEOREMAS DE CORREÇÃO (SOUNDNESS) E PROPRIEDADES DA CADEIA
---------------------------------------------------------------------------- -/

theorem validateGenesis_sound (b : ToonBlock) (exp : Hash256) :
    validateGenesis b exp = true ↔
      b.height = 0 ∧ b.prev_hash = Hash256.zero ∧ b.block_hash = exp := by
  unfold validateGenesis
  simp [Bool.and_eq_true, Hash256.beq_eq_true_iff, and_assoc]

theorem validateLink_sound (a b : ToonBlock) :
    validateLink a b = true ↔ Linked a b := by
  unfold validateLink Linked
  simp [Bool.and_eq_true, Hash256.beq_eq_true_iff]

theorem validateChain_sound : ∀ bs : List ToonBlock,
    validateChain bs = true ↔ ChainVerified bs
  | [] => by simp [validateChain, ChainVerified]
  | [_] => by simp [validateChain, ChainVerified]
  | a :: b :: rest => by
    simp [validateChain, ChainVerified, Bool.and_eq_true, validateLink_sound,
      validateChain_sound (b :: rest)]

theorem validateGenesisC_sound
    (height prev0 prev1 prev2 prev3 bh0 bh1 bh2 bh3 exp0 exp1 exp2 exp3 : UInt64) :
    validateGenesisC height prev0 prev1 prev2 prev3 bh0 bh1 bh2 bh3 exp0 exp1 exp2 exp3 = true ↔
      height = 0 ∧
      Hash256.mk prev0 prev1 prev2 prev3 = Hash256.zero ∧
      Hash256.mk bh0 bh1 bh2 bh3 = Hash256.mk exp0 exp1 exp2 exp3 := by
  unfold validateGenesisC
  simp [Bool.and_eq_true, Hash256.beq_eq_true_iff, and_assoc]

theorem validateLinkC_sound
    (prev_height curr_height : UInt64)
    (prev_bh0 prev_bh1 prev_bh2 prev_bh3 : UInt64)
    (curr_prev0 curr_prev1 curr_prev2 curr_prev3 : UInt64)
    (curr_bh0 curr_bh1 curr_bh2 curr_bh3 : UInt64)
    (exp0 exp1 exp2 exp3 : UInt64) :
    validateLinkC prev_height curr_height
      prev_bh0 prev_bh1 prev_bh2 prev_bh3
      curr_prev0 curr_prev1 curr_prev2 curr_prev3
      curr_bh0 curr_bh1 curr_bh2 curr_bh3
      exp0 exp1 exp2 exp3 = true ↔
      prev_height < curr_height ∧
      curr_height - prev_height = 1 ∧
      Hash256.mk curr_prev0 curr_prev1 curr_prev2 curr_prev3 =
        Hash256.mk prev_bh0 prev_bh1 prev_bh2 prev_bh3 ∧
      Hash256.mk curr_bh0 curr_bh1 curr_bh2 curr_bh3 =
        Hash256.mk exp0 exp1 exp2 exp3 := by
  unfold validateLinkC
  simp [Bool.and_eq_true, Hash256.beq_eq_true_iff, and_assoc]

theorem append_increases_height (l : ToonLedger) (b : ToonBlock) :
    l.blocks.length < (appendBlock l b).blocks.length := by
  unfold appendBlock
  rw [List.length_append, List.length_singleton]
  exact Nat.lt_succ_self l.blocks.length

theorem chain_verified_append_singleton :
    ∀ (bs : List ToonBlock) (b : ToonBlock),
      ChainVerified bs →
      (∀ last, bs.getLast? = some last → Linked last b) →
      ChainVerified (bs ++ [b])
  | [], b, _, _ => by simp [ChainVerified]
  | [a], b, _, hlast => by
    simp only [List.cons_append, List.nil_append, ChainVerified]
    exact ⟨hlast a (by rfl), trivial⟩
  | a :: c :: rest, b, hchain, hlast => by
    simp only [List.cons_append, ChainVerified]
    rcases hchain with ⟨hab, htail⟩
    refine ⟨hab, chain_verified_append_singleton (c :: rest) b htail ?_⟩
    intro last hl
    apply hlast last
    simpa [List.getLast?_cons_cons] using hl

theorem appendBlock_preserves_chain_verified (l : ToonLedger) (b : ToonBlock)
    (hchain : ChainVerified l.blocks)
    (hlink : ∀ last, l.blocks.getLast? = some last → Linked last b) :
    ChainVerified (appendBlock l b).blocks :=
  chain_verified_append_singleton l.blocks b hchain hlink

theorem linked_height_contiguous {a b : ToonBlock} (h : Linked a b) :
    a.height < b.height := by
  rcases h with ⟨_, hh⟩
  rw [hh]
  exact Nat.lt_succ_self a.height

theorem linked_prev_links_hash {a b : ToonBlock} (h : Linked a b) :
    b.prev_hash = a.block_hash :=
  h.1

theorem chain_verified_head {a b : ToonBlock} {rest : List ToonBlock}
    (h : ChainVerified (a :: b :: rest)) : Linked a b :=
  h.1

theorem chain_verified_tail {a b : ToonBlock} {rest : List ToonBlock}
    (h : ChainVerified (a :: b :: rest)) : ChainVerified (b :: rest) :=
  h.2

theorem chain_head_heights_monotone {a b : ToonBlock} {rest : List ToonBlock}
    (h : ChainVerified (a :: b :: rest)) : a.height < b.height :=
  linked_height_contiguous (chain_verified_head h)
