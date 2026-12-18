/-!
# Protocolo Distribuído de Commit (`Propose -> Commit`) sobre Relógios Lógicos

Formalização std-only em Lean 4 (sem Mathlib, sem `sorry`, sem `admit`, sem axiomas
customizados) do protocolo distribuído de quórum `k`-de-`n` sobre relógios lógicos
monotônicos (Lamport + relógio vetorial) para a Camada L9 da federação Arkhe.

Propriedades principais provadas:
1. `commit_soundness`: todo `CommitCertificate` válido garante ao menos `k ≥ 1` votos
   distintos, aprovados (`verdictCode = 0`) sob `lean4-ffi`, respeitando a ordenação
   causal estrita `proposal < commit <= receipt`.
2. `commit_completeness`: qualquer conjunto de `k ≥ 1` votos `PrepareVote` válidos com
   verificadores distintos produz construtivamente um `CommitCertificate` válido.
-/

namespace Arkhe.DistributedCommit

/-- Relógio escalar de Lamport monotônico. -/
structure LamportClock where
  ticks : Nat
  deriving Repr, DecidableEq

/-- Entrada individual de um relógio vetorial (`nodeId -> counter`). -/
structure VectorClockEntry where
  nodeId : Nat
  counter : Nat
  deriving Repr, DecidableEq

/-- Relógio lógico combinado (Lamport + vetor causal). -/
structure LogicalClock where
  lamport : LamportClock
  vector : List VectorClockEntry
  deriving Repr, DecidableEq

/-- Relação causal estrita entre relógios lógicos (`a < b`). -/
def clockLt (a b : LogicalClock) : Prop :=
  a.lamport.ticks < b.lamport.ticks

/-- Relação causal não-estrita entre relógios lógicos (`a <= b`). -/
def clockLe (a b : LogicalClock) : Prop :=
  a.lamport.ticks ≤ b.lamport.ticks

theorem clockLt_trans {a b c : LogicalClock}
    (hab : clockLt a b) (hbc : clockLt b c) : clockLt a c :=
  Nat.lt_trans hab hbc

theorem clockLt_of_lt_of_le {a b c : LogicalClock}
    (hab : clockLt a b) (hbc : clockLe b c) : clockLt a c :=
  Nat.lt_of_lt_of_le hab hbc

theorem clockLe_refl (a : LogicalClock) : clockLe a a :=
  Nat.le_refl a.lamport.ticks

/-- Rodada de proposta formal iniciada pelo coordenador após `WorkIntent` e `CognitiveProposal`. -/
structure ProposalRound where
  round : Nat
  intentDigest : Nat
  proposalDigest : Nat
  intentClock : LogicalClock
  proposalClock : LogicalClock
  deriving Repr, DecidableEq

/-- Voto individual `PrepareVote` emitido por um nó verificador distinto no quórum. -/
structure PrepareVote where
  round : Nat
  intentDigest : Nat
  proposalDigest : Nat
  verifierId : Nat
  approved : Bool
  verdictCode : Nat
  kernelModeFfi : Bool
  clock : LogicalClock
  deriving Repr, DecidableEq

/-- Certificado de commit `k`-de-`n` agregando votos distintos de `PrepareVote`. -/
structure CommitCertificate where
  round : Nat
  intentDigest : Nat
  proposalDigest : Nat
  threshold : Nat
  totalVerifiers : Nat
  commitClock : LogicalClock
  votes : List PrepareVote
  deriving Repr, DecidableEq

/-- Verifica ausência de duplicidade de elementos em uma lista. -/
def NoDup : List Nat → Prop
  | [] => True
  | x :: xs => x ∉ xs ∧ NoDup xs

/-- Todos os votos pertencem a verificadores distintos (sem assinatura duplicada). -/
def distinctVerifiers (votes : List PrepareVote) : Prop :=
  NoDup (votes.map PrepareVote.verifierId)

/-- Predicado de validade individual de um `PrepareVote` para uma `ProposalRound`. -/
def validVote (pr : ProposalRound) (v : PrepareVote) : Prop :=
  v.round = pr.round ∧
  v.intentDigest = pr.intentDigest ∧
  v.proposalDigest = pr.proposalDigest ∧
  v.approved = true ∧
  v.verdictCode = 0 ∧
  v.kernelModeFfi = true ∧
  clockLt pr.proposalClock v.clock

/-- Predicado de validade completa de um `CommitCertificate` até o recibo de execução. -/
def validCommitCertificate
    (pr : ProposalRound)
    (cert : CommitCertificate)
    (receiptClock : LogicalClock) : Prop :=
  clockLt pr.intentClock pr.proposalClock ∧
  cert.round = pr.round ∧
  cert.intentDigest = pr.intentDigest ∧
  cert.proposalDigest = pr.proposalDigest ∧
  cert.threshold ≥ 1 ∧
  cert.votes.length ≥ cert.threshold ∧
  distinctVerifiers cert.votes ∧
  (∀ v, v ∈ cert.votes → validVote pr v) ∧
  clockLt pr.proposalClock cert.commitClock ∧
  (∀ v, v ∈ cert.votes → clockLe v.clock cert.commitClock) ∧
  clockLe cert.commitClock receiptClock

/-- Calcula o máximo dos ticks de Lamport entre um piso e uma lista de votos. -/
def maxVoteTicks (floor : Nat) : List PrepareVote → Nat
  | [] => floor
  | v :: vs => max (maxVoteTicks floor vs) v.clock.lamport.ticks

theorem maxVoteTicks_ge_floor (floor : Nat) (vs : List PrepareVote) :
    floor ≤ maxVoteTicks floor vs := by
  induction vs with
  | nil => exact Nat.le_refl floor
  | cons v rest ih =>
    exact Nat.le_trans ih (Nat.le_max_left _ _)

theorem maxVoteTicks_ge_mem (floor : Nat) (vs : List PrepareVote) :
    ∀ v, v ∈ vs → v.clock.lamport.ticks ≤ maxVoteTicks floor vs := by
  induction vs with
  | nil =>
    intro v hv
    cases hv
  | cons hd tl ih =>
    intro v hv
    cases hv with
    | head =>
      exact Nat.le_max_right _ _
    | tail _ hmem =>
      exact Nat.le_trans (ih v hmem) (Nat.le_max_left _ _)

/-- Constrói o relógio lógico de commit estritamente superior à proposta e ≥ todos os votos. -/
def buildCommitClock (proposalClock : LogicalClock) (votes : List PrepareVote) : LogicalClock :=
  { lamport := { ticks := maxVoteTicks proposalClock.lamport.ticks votes + 1 }
    vector := proposalClock.vector }

theorem buildCommitClock_gt_proposal (proposalClock : LogicalClock) (votes : List PrepareVote) :
    clockLt proposalClock (buildCommitClock proposalClock votes) := by
  unfold clockLt buildCommitClock
  exact Nat.lt_succ_of_le (maxVoteTicks_ge_floor proposalClock.lamport.ticks votes)

theorem buildCommitClock_ge_votes (proposalClock : LogicalClock) (votes : List PrepareVote) :
    ∀ v, v ∈ votes → clockLe v.clock (buildCommitClock proposalClock votes) := by
  intro v hv
  unfold clockLe buildCommitClock
  exact Nat.le_trans (maxVoteTicks_ge_mem proposalClock.lamport.ticks votes v hv) (Nat.le_succ _)

/--
Teorema de Correção (`commit_soundness`):
Se um `CommitCertificate` é válido para a rodada `pr` e relógio de recibo `receiptClock`,
então:
1. O quórum tem pelo menos `k ≥ 1` votos distintos de verificadores;
2. Todo voto participante foi aprovado (`verdictCode = 0`) sob `lean4-ffi`;
3. A cadeia causal `intent < proposal < commit <= receipt` é estritamente monotônica
   (logo `intent < receipt`).
-/
theorem commit_soundness
    (pr : ProposalRound)
    (cert : CommitCertificate)
    (receiptClock : LogicalClock)
    (hvalid : validCommitCertificate pr cert receiptClock) :
    (cert.threshold ≥ 1 ∧ cert.votes.length ≥ cert.threshold ∧ distinctVerifiers cert.votes) ∧
    (∀ v, v ∈ cert.votes → v.approved = true ∧ v.verdictCode = 0 ∧ v.kernelModeFfi = true) ∧
    (clockLt pr.intentClock pr.proposalClock ∧
      clockLt pr.proposalClock cert.commitClock ∧
      clockLe cert.commitClock receiptClock ∧
      clockLt pr.intentClock receiptClock) := by
  rcases hvalid with
    ⟨h_ip, _, _, _, h_k, h_len, h_dup, h_votes, h_pc, _, h_cr⟩
  refine ⟨⟨h_k, h_len, h_dup⟩, ?_, ⟨h_ip, h_pc, h_cr, ?_⟩⟩
  · intro v hv
    rcases h_votes v hv with ⟨_, _, _, happ, hcode, hffi, _⟩
    exact ⟨happ, hcode, hffi⟩
  · exact clockLt_of_lt_of_le (clockLt_trans h_ip h_pc) h_cr

/--
Corolário fail-closed: um conjunto com menos de `threshold` votos nunca forma um
`CommitCertificate` válido.
-/
theorem insufficient_quorum_cannot_commit
    (pr : ProposalRound)
    (cert : CommitCertificate)
    (receiptClock : LogicalClock)
    (hshort : cert.votes.length < cert.threshold) :
    ¬ validCommitCertificate pr cert receiptClock := by
  intro hvalid
  rcases hvalid with ⟨_, _, _, _, _, h_len, _, _, _, _, _⟩
  exact Nat.not_le_of_gt hshort h_len

/--
Teorema de Completude (`commit_completeness`):
Dada uma rodada `pr` com `intent < proposal`, um limiar `k ≥ 1` e uma lista `vs` de pelo
menos `k` votos `PrepareVote` válidos de verificadores distintos, existe construtivamente
um `CommitCertificate` que satisfaz `validCommitCertificate pr cert cert.commitClock`.
-/
theorem commit_completeness
    (pr : ProposalRound)
    (k n : Nat)
    (vs : List PrepareVote)
    (h_ip : clockLt pr.intentClock pr.proposalClock)
    (h_k : k ≥ 1)
    (h_len : vs.length ≥ k)
    (h_dup : distinctVerifiers vs)
    (h_votes : ∀ v, v ∈ vs → validVote pr v) :
    ∃ cert : CommitCertificate, validCommitCertificate pr cert cert.commitClock := by
  let cclock := buildCommitClock pr.proposalClock vs
  refine ⟨{
    round := pr.round
    intentDigest := pr.intentDigest
    proposalDigest := pr.proposalDigest
    threshold := k
    totalVerifiers := n
    commitClock := cclock
    votes := vs
  }, ?_⟩
  refine ⟨h_ip, rfl, rfl, rfl, h_k, h_len, h_dup, h_votes,
    buildCommitClock_gt_proposal pr.proposalClock vs,
    buildCommitClock_ge_votes pr.proposalClock vs,
    clockLe_refl cclock⟩

end Arkhe.DistributedCommit
