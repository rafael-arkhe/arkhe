import Init

/-!
# BLOCO 509 — Consolidação Final (v69)
Contrato formal do Ledger de TOONs (`toon_ledger.py`): cadeia de hashes
append-only na cauda (`tail-append`), tamper-evidente.
Modelo `Init`-only sem Mathlib, zero `sorry`, zero axiomas customizados.

* O hash é parametrizado por uma interface determinística abstrata `Hasher`
  (`index -> prev_hash -> payload -> digest`), espelhando
  `sha256text(f"{index}|{prev_hash}|{payload}")` em `toon_ledger.py`.
* A resistência a pré-imagem criptográfica do SHA-256 real está fora do escopo
  de Lean `Init` (pré-condição de fronteira criptográfica).
-/

/-- Interface determinística abstrata de hash para blocos do ledger. -/
structure Hasher where
  hash : Nat → String → String → String

/-- Hash anterior do bloco gênese (`"0" * 64` em `toon_ledger.py`). -/
def GENESIS_PREV_HASH : String :=
  "0000000000000000000000000000000000000000000000000000000000000000"

structure ToonBlock where
  height : Nat
  prev_hash : String
  block_hash : String
  record_content : String
deriving Repr, BEq

structure ToonLedger where
  blocks : List ToonBlock
deriving Repr, BEq

/-- Integridade do hash do bloco individual segundo o `Hasher`. -/
def BlockHashValid (H : Hasher) (b : ToonBlock) : Prop :=
  b.block_hash = H.hash b.height b.prev_hash b.record_content

/-- Encadeamento adjacente em ordem crescente (tail-append). -/
def Linked (a b : ToonBlock) : Prop :=
  b.prev_hash = a.block_hash ∧ b.height = a.height + 1

/-- Predicado indutivo de cadeia íntegra: cada bloco tem hash válido e cada
    par consecutivo é encadeado (`b.prev_hash = a.block_hash ∧ b.height = a.height + 1`). -/
def ChainVerified (H : Hasher) : List ToonBlock → Prop
  | [] => True
  | [b] => BlockHashValid H b
  | a :: b :: rest => BlockHashValid H a ∧ Linked a b ∧ ChainVerified H (b :: rest)

/-- Validador executável da cadeia (espelho de `ToonLedger.verify_chain` em `toon_ledger.py`). -/
def verifyChain (H : Hasher) : List ToonBlock → Bool
  | [] => true
  | [b] => decide (b.block_hash = H.hash b.height b.prev_hash b.record_content)
  | a :: b :: rest =>
      decide (a.block_hash = H.hash a.height a.prev_hash a.record_content) &&
      decide (b.prev_hash = a.block_hash) &&
      decide (b.height = a.height + 1) &&
      verifyChain H (b :: rest)

/-- Constrói o próximo bloco na cauda do ledger (espelho de `_append` em `toon_ledger.py`). -/
def nextBlock (H : Hasher) (l : ToonLedger) (content : String) : ToonBlock :=
  match l.blocks.getLast? with
  | none =>
      { height := 0
        prev_hash := GENESIS_PREV_HASH
        block_hash := H.hash 0 GENESIS_PREV_HASH content
        record_content := content }
  | some last =>
      let h := last.height + 1
      { height := h
        prev_hash := last.block_hash
        block_hash := H.hash h last.block_hash content
        record_content := content }

/-- Anexa um novo bloco na cauda (`tail-append`), espelhando `self.chain.append(block)`
    em `toon_ledger.py`. -/
def appendBlock (H : Hasher) (l : ToonLedger) (content : String) : ToonLedger :=
  { blocks := l.blocks ++ [nextBlock H l content] }

/-- Ledger inicial contendo apenas o bloco gênese. -/
def genesisLedger (H : Hasher) (genesisPayload : String) : ToonLedger :=
  appendBlock H { blocks := [] } genesisPayload

/- ---------------------------------------------------------------------------
   TEOREMAS DE DETERMINISMO, SOLIDEZ E PRESERVAÇÃO DE CADEIA
---------------------------------------------------------------------------- -/

/-- Determinismo da interface de hash para qualquer `H : Hasher`. -/
theorem block_hash_deterministic (H : Hasher)
    (i1 i2 : Nat) (p1 p2 c1 c2 : String)
    (hi : i1 = i2) (hp : p1 = p2) (hc : c1 = c2) :
    H.hash i1 p1 c1 = H.hash i2 p2 c2 := by
  subst hi
  subst hp
  subst hc
  rfl

/-- Anexar na cauda sempre aumenta o comprimento do ledger em exatamente 1. -/
theorem append_increases_height (H : Hasher) (l : ToonLedger) (content : String) :
    l.blocks.length < (appendBlock H l content).blocks.length := by
  unfold appendBlock
  rw [List.length_append, List.length_singleton]
  exact Nat.lt_succ_self l.blocks.length

/-- Lema auxiliar: anexar um bloco `nb` ligado ao último elemento preserva `ChainVerified`. -/
theorem chain_verified_append_tail (H : Hasher) (blocks : List ToonBlock) (nb : ToonBlock)
    (hv : ChainVerified H blocks)
    (hnb : BlockHashValid H nb)
    (hlink : ∀ last, blocks.getLast? = some last → Linked last nb) :
    ChainVerified H (blocks ++ [nb]) := by
  induction blocks with
  | nil =>
      simpa [ChainVerified] using hnb
  | cons a rest ih =>
      cases rest with
      | nil =>
          simp only [List.cons_append, List.nil_append, ChainVerified]
          refine ⟨hv, hlink a (by simp), hnb⟩
      | cons b tail =>
          simp only [ChainVerified] at hv
          rcases hv with ⟨ha, hab, hrest⟩
          simp only [List.cons_append, ChainVerified]
          refine ⟨ha, hab, ?_⟩
          apply ih hrest
          intro last hlast
          apply hlink last
          simpa using hlast

/-- Teorema central: `appendBlock` (tail-append) preserva `ChainVerified`
    para qualquer `Hasher` determinístico. -/
theorem append_preserves_chain_verified (H : Hasher) (l : ToonLedger) (content : String)
    (hv : ChainVerified H l.blocks) :
    ChainVerified H (appendBlock H l content).blocks := by
  unfold appendBlock
  apply chain_verified_append_tail H l.blocks (nextBlock H l content) hv
  · unfold nextBlock BlockHashValid
    cases hlast : l.blocks.getLast? with
    | none => rfl
    | some last => rfl
  · intro last hlast
    unfold nextBlock Linked
    rw [hlast]
    exact ⟨rfl, rfl⟩

/-- Solidez do validador executável: `verifyChain H blocks = true` implica `ChainVerified H blocks`. -/
theorem verifyChain_sound (H : Hasher) (blocks : List ToonBlock)
    (h : verifyChain H blocks = true) :
    ChainVerified H blocks := by
  induction blocks with
  | nil =>
      trivial
  | cons a rest ih =>
      cases rest with
      | nil =>
          unfold verifyChain at h
          simp only [decide_eq_true_eq] at h
          exact h
      | cons b tail =>
          unfold verifyChain at h
          simp only [Bool.and_eq_true, decide_eq_true_eq] at h
          rcases h with ⟨⟨⟨ha, hprev⟩, hheight⟩, htail⟩
          exact ⟨ha, ⟨hprev, hheight⟩, ih htail⟩

/-- Completude do validador executável: `ChainVerified H blocks` implica `verifyChain H blocks = true`. -/
theorem verifyChain_complete (H : Hasher) (blocks : List ToonBlock)
    (h : ChainVerified H blocks) :
    verifyChain H blocks = true := by
  induction blocks with
  | nil =>
      rfl
  | cons a rest ih =>
      cases rest with
      | nil =>
          unfold verifyChain
          simp only [decide_eq_true_eq]
          exact h
      | cons b tail =>
          rcases h with ⟨ha, ⟨hprev, hheight⟩, htail⟩
          unfold verifyChain
          simp only [Bool.and_eq_true, decide_eq_true_eq]
          exact ⟨⟨⟨ha, hprev⟩, hheight⟩, ih htail⟩

/-- Corolário operacional: `appendBlock` preserva `verifyChain = true`. -/
theorem append_preserves_verifyChain (H : Hasher) (l : ToonLedger) (content : String)
    (hv : verifyChain H l.blocks = true) :
    verifyChain H (appendBlock H l content).blocks = true := by
  exact verifyChain_complete H _ (append_preserves_chain_verified H l content (verifyChain_sound H l.blocks hv))

/-- O ledger gênese é sempre válido. -/
theorem genesis_chain_verified (H : Hasher) (payload : String) :
    ChainVerified H (genesisLedger H payload).blocks := by
  exact append_preserves_chain_verified H { blocks := [] } payload trivial

/-- Blocos adjacentes ligados têm alturas estritamente crescentes. -/
theorem linked_height_contiguous {a b : ToonBlock} (h : Linked a b) :
    a.height < b.height := by
  rcases h with ⟨_, hh⟩
  rw [hh]
  exact Nat.lt_succ_self a.height

/-- Cadeia verificada na cabeça implica alturas adjacentes estritamente crescentes. -/
theorem chain_head_heights_monotone (H : Hasher) {a b : ToonBlock} {rest : List ToonBlock}
    (h : ChainVerified H (a :: b :: rest)) : a.height < b.height := by
  rcases h with ⟨_, hab, _⟩
  exact linked_height_contiguous hab
