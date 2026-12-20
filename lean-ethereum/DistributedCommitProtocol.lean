/-!
# Protocolo Distribuído de Commit (`Propose -> Commit`) sobre Relógios Lógicos

Formalização std-only em Lean 4 (sem Mathlib, sem `sorry`, sem `admit`, sem axiomas
customizados) do protocolo distribuído de quórum `k`-de-`n` sobre relógios lógicos
monotônicos (Lamport + relógio vetorial) para a Camada L9 da federação Arkhe.

Propriedades principais provadas:
1. `commit_soundness`: todo `CommitCertificate` válido sob `validCommitUnderEnvelope` garante
   ao menos `k ≥ 1` votos distintos, aprovados (`verdictCode = 0`) sob `lean4-ffi`, respeitando
   a ordenação causal estrita `proposal < commit <= receipt` dentro do `OperationalEnvelope`.
2. `commit_completeness`: qualquer conjunto de `k ≥ 1` votos `PrepareVote` válidos com
   verificadores distintos cujos limites de latência, timeout e razão de quórum respeitem o
   `OperationalEnvelope` produz construtivamente um `CommitCertificate` válido.
3. `envelope_breach_forces_reconciliation_required`: qualquer commit estruturalmente válido
   que viole o `OperationalEnvelope` transita obrigatoriamente para `RECONCILIATION_REQUIRED`.
4. `timeout_breach_cannot_commit`: qualquer violação de `commitTimeoutTicks` impede o
   resultado `COMMITTED` em modo fail-closed.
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

/-- Envelope operacional para execução válida de uma rodada distribuída de commit.
    - `maxRoundLatency`: latência máxima permitida entre proposta e commit (em ticks de Lamport).
    - `commitTimeoutTicks`: tempo limite total entre intenção e commit/recibo (em ticks de Lamport).
    - `minQuorumRatio`: razão mínima percentual (`0..100`) de disponibilidade de quórum
      (`votes.length * 100 ≥ totalVerifiers * minQuorumRatio`, com `totalVerifiers > 0`). -/
structure OperationalEnvelope where
  maxRoundLatency : Nat
  commitTimeoutTicks : Nat
  minQuorumRatio : Nat
  deriving Repr, DecidableEq

/-- Resultado canônico da avaliação de commit sob envelope operacional. -/
inductive CommitOutcome where
  | COMMITTED
  | RECONCILIATION_REQUIRED
  | REJECTED
  deriving Repr, DecidableEq, BEq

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

/-- Pré-condições de envelope operacional para uma rodada de commit:
    1. Latência da rodada (`commit - proposal`) limitada por `maxRoundLatency`;
    2. Tempo decorrido até o commit (`commit - intent`) e até o recibo (`receipt - intent`)
       limitado por `commitTimeoutTicks`;
    3. Disponibilidade de quórum (`totalVerifiers > 0` e
       `votes.length * 100 ≥ totalVerifiers * minQuorumRatio`). -/
def withinOperationalEnvelope
    (env : OperationalEnvelope)
    (pr : ProposalRound)
    (cert : CommitCertificate)
    (receiptClock : LogicalClock) : Prop :=
  cert.commitClock.lamport.ticks - pr.proposalClock.lamport.ticks ≤ env.maxRoundLatency ∧
  cert.commitClock.lamport.ticks - pr.intentClock.lamport.ticks ≤ env.commitTimeoutTicks ∧
  receiptClock.lamport.ticks - pr.intentClock.lamport.ticks ≤ env.commitTimeoutTicks ∧
  cert.totalVerifiers > 0 ∧
  cert.votes.length * 100 ≥ cert.totalVerifiers * env.minQuorumRatio

/-- Predicado de validade completa de um `CommitCertificate` sob envelope operacional
    até o recibo de execução. -/
def validCommitUnderEnvelope
    (env : OperationalEnvelope)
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
  clockLe cert.commitClock receiptClock ∧
  withinOperationalEnvelope env pr cert receiptClock

/-- Versão computável de verificação de ausência de duplicidade em uma lista de identificadores. -/
def noDupBool : List Nat → Bool
  | [] => true
  | x :: xs => !(xs.contains x) && noDupBool xs

/-- Versão computável de verificação de verificadores distintos. -/
def distinctVerifiersBool (votes : List PrepareVote) : Bool :=
  noDupBool (votes.map PrepareVote.verifierId)

/-- Versão computável de validade individual de um `PrepareVote`. -/
def validVoteBool (pr : ProposalRound) (v : PrepareVote) : Bool :=
  decide (v.round = pr.round) &&
  decide (v.intentDigest = pr.intentDigest) &&
  decide (v.proposalDigest = pr.proposalDigest) &&
  v.approved &&
  decide (v.verdictCode = 0) &&
  v.kernelModeFfi &&
  decide (pr.proposalClock.lamport.ticks < v.clock.lamport.ticks)

/-- Verificação computável do núcleo estrutural, criptográfico e causal do commit
    (independente do envelope operacional). -/
def validCommitCoreBool
    (pr : ProposalRound)
    (cert : CommitCertificate)
    (receiptClock : LogicalClock) : Bool :=
  decide (pr.intentClock.lamport.ticks < pr.proposalClock.lamport.ticks) &&
  decide (cert.round = pr.round) &&
  decide (cert.intentDigest = pr.intentDigest) &&
  decide (cert.proposalDigest = pr.proposalDigest) &&
  decide (1 ≤ cert.threshold) &&
  decide (cert.threshold ≤ cert.votes.length) &&
  distinctVerifiersBool cert.votes &&
  cert.votes.all (validVoteBool pr) &&
  decide (pr.proposalClock.lamport.ticks < cert.commitClock.lamport.ticks) &&
  cert.votes.all (fun v => decide (v.clock.lamport.ticks ≤ cert.commitClock.lamport.ticks)) &&
  decide (cert.commitClock.lamport.ticks ≤ receiptClock.lamport.ticks)

/-- Verificação computável do envelope operacional (latência máxima de rodada, timeout e
    disponibilidade mínima de quórum). -/
def withinEnvelopeBool
    (env : OperationalEnvelope)
    (pr : ProposalRound)
    (cert : CommitCertificate)
    (receiptClock : LogicalClock) : Bool :=
  decide (cert.commitClock.lamport.ticks - pr.proposalClock.lamport.ticks ≤ env.maxRoundLatency) &&
  decide (cert.commitClock.lamport.ticks - pr.intentClock.lamport.ticks ≤ env.commitTimeoutTicks) &&
  decide (receiptClock.lamport.ticks - pr.intentClock.lamport.ticks ≤ env.commitTimeoutTicks) &&
  decide (0 < cert.totalVerifiers) &&
  decide (cert.totalVerifiers * env.minQuorumRatio ≤ cert.votes.length * 100)

/-- Função pura de avaliação do commit distribuído sob `OperationalEnvelope`:
    - retorna `REJECTED` se a validação estrutural/causal/quórum falhar;
    - retorna `RECONCILIATION_REQUIRED` se o núcleo do commit for válido, mas o envelope
      operacional for violado (latência, timeout ou razão de quórum);
    - retorna `COMMITTED` somente quando núcleo e envelope operacional são satisfeitos. -/
def evaluateCommitWithEnvelope
    (env : OperationalEnvelope)
    (pr : ProposalRound)
    (cert : CommitCertificate)
    (receiptClock : LogicalClock) : CommitOutcome :=
  if !validCommitCoreBool pr cert receiptClock then
    .REJECTED
  else if !withinEnvelopeBool env pr cert receiptClock then
    .RECONCILIATION_REQUIRED
  else
    .COMMITTED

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
Teorema de Correção (`commit_soundness`) preservado como corolário dentro do envelope operacional:
Se um `CommitCertificate` satisfaz `validCommitUnderEnvelope env pr cert receiptClock`, então:
1. O quórum tem pelo menos `k ≥ 1` votos distintos de verificadores;
2. Todo voto participante foi aprovado (`verdictCode = 0`) sob `lean4-ffi`;
3. A cadeia causal `intent < proposal < commit <= receipt` é estritamente monotônica
   (logo `intent < receipt`).
-/
theorem commit_soundness
    (env : OperationalEnvelope)
    (pr : ProposalRound)
    (cert : CommitCertificate)
    (receiptClock : LogicalClock)
    (hvalid : validCommitUnderEnvelope env pr cert receiptClock) :
    (cert.threshold ≥ 1 ∧ cert.votes.length ≥ cert.threshold ∧ distinctVerifiers cert.votes) ∧
    (∀ v, v ∈ cert.votes → v.approved = true ∧ v.verdictCode = 0 ∧ v.kernelModeFfi = true) ∧
    (clockLt pr.intentClock pr.proposalClock ∧
      clockLt pr.proposalClock cert.commitClock ∧
      clockLe cert.commitClock receiptClock ∧
      clockLt pr.intentClock receiptClock) := by
  rcases hvalid with
    ⟨h_ip, _, _, _, h_k, h_len, h_dup, h_votes, h_pc, _, h_cr, _⟩
  refine ⟨⟨h_k, h_len, h_dup⟩, ?_, ⟨h_ip, h_pc, h_cr, ?_⟩⟩
  · intro v hv
    rcases h_votes v hv with ⟨_, _, _, happ, hcode, hffi, _⟩
    exact ⟨happ, hcode, hffi⟩
  · exact clockLt_of_lt_of_le (clockLt_trans h_ip h_pc) h_cr

/--
Corolário fail-closed: um conjunto com menos de `threshold` votos nunca forma um
`CommitCertificate` válido sob nenhum envelope operacional.
-/
theorem insufficient_quorum_cannot_commit
    (env : OperationalEnvelope)
    (pr : ProposalRound)
    (cert : CommitCertificate)
    (receiptClock : LogicalClock)
    (hshort : cert.votes.length < cert.threshold) :
    ¬ validCommitUnderEnvelope env pr cert receiptClock := by
  intro hvalid
  rcases hvalid with ⟨_, _, _, _, _, h_len, _, _, _, _, _, _⟩
  exact Nat.not_le_of_gt hshort h_len

/--
Teorema de Completude (`commit_completeness`):
Dada uma rodada `pr` com `intent < proposal`, um limiar `k ≥ 1`, uma lista `vs` de pelo
menos `k` votos `PrepareVote` válidos de verificadores distintos e conformidade do relógio
construído com o `OperationalEnvelope`, existe construtivamente um `CommitCertificate` que
satisfaz `validCommitUnderEnvelope env pr cert cert.commitClock`.
-/
theorem commit_completeness
    (env : OperationalEnvelope)
    (pr : ProposalRound)
    (k n : Nat)
    (vs : List PrepareVote)
    (h_ip : clockLt pr.intentClock pr.proposalClock)
    (h_k : k ≥ 1)
    (h_len : vs.length ≥ k)
    (h_dup : distinctVerifiers vs)
    (h_votes : ∀ v, v ∈ vs → validVote pr v)
    (h_lat : (buildCommitClock pr.proposalClock vs).lamport.ticks - pr.proposalClock.lamport.ticks ≤ env.maxRoundLatency)
    (h_timeout : (buildCommitClock pr.proposalClock vs).lamport.ticks - pr.intentClock.lamport.ticks ≤ env.commitTimeoutTicks)
    (h_n_pos : n > 0)
    (h_ratio : vs.length * 100 ≥ n * env.minQuorumRatio) :
    ∃ cert : CommitCertificate, validCommitUnderEnvelope env pr cert cert.commitClock := by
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
    clockLe_refl cclock,
    ⟨h_lat, h_timeout, h_timeout, h_n_pos, h_ratio⟩⟩

-- ============================================================================
-- PROVAS DE ENVELOPE OPERACIONAL E TRANSIÇÃO PARA `RECONCILIATION_REQUIRED`
-- ============================================================================

private theorem mem_implies_contains_true (x : Nat) :
    ∀ xs : List Nat, x ∈ xs → xs.contains x = true
  | [], h => nomatch h
  | y :: ys, h => by
    cases h with
    | head =>
      simp [List.contains, List.elem]
    | tail _ hmem =>
      have ih := mem_implies_contains_true x ys hmem
      simp only [List.contains, List.elem] at ih ⊢
      cases hxy : (x == y) with
      | true => rfl
      | false => exact ih

private theorem noDupBool_eq_true_implies_NoDup :
    ∀ xs : List Nat, noDupBool xs = true → NoDup xs
  | [], _ => trivial
  | x :: xs, h => by
    unfold noDupBool at h
    simp only [Bool.and_eq_true, Bool.not_eq_true'] at h
    rcases h with ⟨hnotmem, htail⟩
    refine ⟨?_, noDupBool_eq_true_implies_NoDup xs htail⟩
    intro hmem
    have hcontains : xs.contains x = true := mem_implies_contains_true x xs hmem
    rw [hcontains] at hnotmem
    cases hnotmem

private theorem validVoteBool_eq_true_implies_validVote
    (pr : ProposalRound) (v : PrepareVote)
    (h : validVoteBool pr v = true) :
    validVote pr v := by
  unfold validVoteBool at h
  simp only [Bool.and_eq_true, decide_eq_true_eq] at h
  rcases h with ⟨⟨⟨⟨⟨⟨h1, h2⟩, h3⟩, h4⟩, h5⟩, h6⟩, h7⟩
  exact ⟨h1, h2, h3, h4, h5, h6, h7⟩

/-- Equivalência entre o verificador computável `withinEnvelopeBool` e o predicado
    proposicional `withinOperationalEnvelope`. -/
theorem withinEnvelopeBool_eq_true_iff
    (env : OperationalEnvelope)
    (pr : ProposalRound)
    (cert : CommitCertificate)
    (receiptClock : LogicalClock) :
    withinEnvelopeBool env pr cert receiptClock = true ↔
      withinOperationalEnvelope env pr cert receiptClock := by
  unfold withinEnvelopeBool withinOperationalEnvelope
  simp only [Bool.and_eq_true, decide_eq_true_eq]
  constructor
  · rintro ⟨⟨⟨⟨hlat, hct⟩, hrt⟩, hpos⟩, hratio⟩
    exact ⟨hlat, hct, hrt, hpos, hratio⟩
  · rintro ⟨hlat, hct, hrt, hpos, hratio⟩
    exact ⟨⟨⟨⟨hlat, hct⟩, hrt⟩, hpos⟩, hratio⟩

private theorem withinEnvelopeBool_eq_false_of_not_within
    (env : OperationalEnvelope)
    (pr : ProposalRound)
    (cert : CommitCertificate)
    (receiptClock : LogicalClock)
    (hbreach : ¬ withinOperationalEnvelope env pr cert receiptClock) :
    withinEnvelopeBool env pr cert receiptClock = false := by
  cases h : withinEnvelopeBool env pr cert receiptClock with
  | false => rfl
  | true =>
    exact False.elim (hbreach ((withinEnvelopeBool_eq_true_iff env pr cert receiptClock).mp h))

/--
Teorema principal de envelope operacional (`envelope_breach_forces_reconciliation_required`):
Se o núcleo estrutural/causal/quórum do commit é válido (`validCommitCoreBool = true`),
mas o `OperationalEnvelope` é violado (`¬ withinOperationalEnvelope`), então
`evaluateCommitWithEnvelope` retorna obrigatoriamente `CommitOutcome.RECONCILIATION_REQUIRED`.
-/
theorem envelope_breach_forces_reconciliation_required
    (env : OperationalEnvelope)
    (pr : ProposalRound)
    (cert : CommitCertificate)
    (receiptClock : LogicalClock)
    (hcore : validCommitCoreBool pr cert receiptClock = true)
    (hbreach : ¬ withinOperationalEnvelope env pr cert receiptClock) :
    evaluateCommitWithEnvelope env pr cert receiptClock = .RECONCILIATION_REQUIRED := by
  unfold evaluateCommitWithEnvelope
  have henvFalse : withinEnvelopeBool env pr cert receiptClock = false :=
    withinEnvelopeBool_eq_false_of_not_within env pr cert receiptClock hbreach
  simp [hcore, henvFalse]

/--
Teorema fail-closed de timeout (`timeout_breach_cannot_commit`):
Se a diferença de ticks de Lamport até o commit ou até o recibo excede
`env.commitTimeoutTicks`, então `evaluateCommitWithEnvelope` nunca pode retornar `COMMITTED`.
-/
theorem timeout_breach_cannot_commit
    (env : OperationalEnvelope)
    (pr : ProposalRound)
    (cert : CommitCertificate)
    (receiptClock : LogicalClock)
    (htimeout :
      cert.commitClock.lamport.ticks - pr.intentClock.lamport.ticks > env.commitTimeoutTicks ∨
      receiptClock.lamport.ticks - pr.intentClock.lamport.ticks > env.commitTimeoutTicks) :
    evaluateCommitWithEnvelope env pr cert receiptClock ≠ .COMMITTED := by
  have hbreach : ¬ withinOperationalEnvelope env pr cert receiptClock := by
    intro hwithin
    rcases hwithin with ⟨_, hct, hrt, _, _⟩
    cases htimeout with
    | inl h1 => exact Nat.not_le_of_gt h1 hct
    | inr h2 => exact Nat.not_le_of_gt h2 hrt
  have henvFalse : withinEnvelopeBool env pr cert receiptClock = false :=
    withinEnvelopeBool_eq_false_of_not_within env pr cert receiptClock hbreach
  unfold evaluateCommitWithEnvelope
  cases hcore : validCommitCoreBool pr cert receiptClock <;> simp [henvFalse]

/--
Ponte entre a função executável `evaluateCommitWithEnvelope` e `validCommitUnderEnvelope`:
se a avaliação retorna `COMMITTED`, o certificado satisfaz integralmente
`validCommitUnderEnvelope` (e, por corolário, `commit_soundness`).
-/
theorem evaluateCommitWithEnvelope_committed_implies_valid
    (env : OperationalEnvelope)
    (pr : ProposalRound)
    (cert : CommitCertificate)
    (receiptClock : LogicalClock)
    (hcomm : evaluateCommitWithEnvelope env pr cert receiptClock = .COMMITTED) :
    validCommitUnderEnvelope env pr cert receiptClock := by
  unfold evaluateCommitWithEnvelope at hcomm
  cases hcore : validCommitCoreBool pr cert receiptClock with
  | false =>
    simp [hcore] at hcomm
  | true =>
    cases henv : withinEnvelopeBool env pr cert receiptClock with
    | false =>
      simp [hcore, henv] at hcomm
    | true =>
      have hwithin : withinOperationalEnvelope env pr cert receiptClock :=
        (withinEnvelopeBool_eq_true_iff env pr cert receiptClock).mp henv
      unfold validCommitCoreBool at hcore
      simp only [Bool.and_eq_true, decide_eq_true_eq, List.all_eq_true] at hcore
      rcases hcore with
        ⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨h_ip, h_r⟩, h_id⟩, h_pd⟩, h_k⟩, h_len⟩, h_dup⟩, h_votes⟩, h_pc⟩, h_vc⟩, h_cr⟩
      refine ⟨h_ip, h_r, h_id, h_pd, h_k, h_len,
        noDupBool_eq_true_implies_NoDup _ h_dup,
        ?_, h_pc, ?_, h_cr, hwithin⟩
      · intro v hv
        exact validVoteBool_eq_true_implies_validVote pr v (h_votes v hv)
      · intro v hv
        exact h_vc v hv

-- ============================================================================
-- TESTEMUNHAS EXECUTÁVEIS DE ANTI-VACUIDADE (`decide`)
-- ============================================================================

/-- Envelope operacional canônico para testemunhas executáveis:
    latência máxima de rodada = 10 ticks, timeout total = 20 ticks, quórum mínimo = 66%. -/
def witnessEnvelope : OperationalEnvelope :=
  { maxRoundLatency := 10
    commitTimeoutTicks := 20
    minQuorumRatio := 66 }

/-- Rodada de proposta concreta para testemunhas (`intent = 10 < proposal = 15`). -/
def witnessProposalRound : ProposalRound :=
  { round := 1
    intentDigest := 101
    proposalDigest := 202
    intentClock := { lamport := { ticks := 10 }, vector := [] }
    proposalClock := { lamport := { ticks := 15 }, vector := [] } }

/-- Dois votos `PrepareVote` válidos de verificadores distintos (`1` e `2`). -/
def witnessVotes : List PrepareVote :=
  [ { round := 1
      intentDigest := 101
      proposalDigest := 202
      verifierId := 1
      approved := true
      verdictCode := 0
      kernelModeFfi := true
      clock := { lamport := { ticks := 18 }, vector := [] } },
    { round := 1
      intentDigest := 101
      proposalDigest := 202
      verifierId := 2
      approved := true
      verdictCode := 0
      kernelModeFfi := true
      clock := { lamport := { ticks := 19 }, vector := [] } } ]

/-- Certificado dentro do envelope (`commit = 20`, latência `5 ≤ 10`, timeout `10 ≤ 20`, 2/3 ≥ 66%). -/
def witnessValidCert : CommitCertificate :=
  { round := 1
    intentDigest := 101
    proposalDigest := 202
    threshold := 2
    totalVerifiers := 3
    commitClock := { lamport := { ticks := 20 }, vector := [] }
    votes := witnessVotes }

/-- Certificado com violação de `maxRoundLatency` (`commit = 26`, latência `11 > 10`). -/
def witnessLatencyBreachCert : CommitCertificate :=
  { witnessValidCert with
    commitClock := { lamport := { ticks := 26 }, vector := [] } }

/-- Certificado com violação de `minQuorumRatio` (`2/4 = 50% < 66%`, mantendo `threshold = 2`). -/
def witnessQuorumRatioBreachCert : CommitCertificate :=
  { witnessValidCert with
    totalVerifiers := 4 }

/-- Relógio de recibo dentro do timeout (`21 - 10 = 11 ≤ 20`). -/
def witnessValidReceiptClock : LogicalClock :=
  { lamport := { ticks := 21 }, vector := [] }

/-- Relógio de recibo violando `commitTimeoutTicks` (`31 - 10 = 21 > 20`). -/
def witnessTimeoutReceiptClock : LogicalClock :=
  { lamport := { ticks := 31 }, vector := [] }

/-- Testemunha executável: caso dentro do `OperationalEnvelope` resulta em `COMMITTED`. -/
theorem envelope_valid_commit_witness :
    evaluateCommitWithEnvelope
      witnessEnvelope witnessProposalRound witnessValidCert witnessValidReceiptClock =
      .COMMITTED := by
  decide

/-- Testemunha executável: violação de `maxRoundLatency` resulta em `RECONCILIATION_REQUIRED`. -/
theorem envelope_latency_breach_witness :
    evaluateCommitWithEnvelope
      witnessEnvelope witnessProposalRound witnessLatencyBreachCert
      { lamport := { ticks := 26 }, vector := [] } =
      .RECONCILIATION_REQUIRED := by
  decide

/-- Testemunha executável: violação de `commitTimeoutTicks` resulta em `RECONCILIATION_REQUIRED`. -/
theorem envelope_timeout_breach_witness :
    evaluateCommitWithEnvelope
      witnessEnvelope witnessProposalRound witnessValidCert witnessTimeoutReceiptClock =
      .RECONCILIATION_REQUIRED := by
  decide

/-- Testemunha executável: violação de `minQuorumRatio` resulta em `RECONCILIATION_REQUIRED`. -/
theorem envelope_quorum_ratio_breach_witness :
    evaluateCommitWithEnvelope
      witnessEnvelope witnessProposalRound witnessQuorumRatioBreachCert witnessValidReceiptClock =
      .RECONCILIATION_REQUIRED := by
  decide

example :
    evaluateCommitWithEnvelope
      witnessEnvelope witnessProposalRound witnessValidCert witnessValidReceiptClock =
      .COMMITTED := by
  decide

example :
    evaluateCommitWithEnvelope
      witnessEnvelope witnessProposalRound witnessLatencyBreachCert
      { lamport := { ticks := 26 }, vector := [] } =
      .RECONCILIATION_REQUIRED := by
  decide

example :
    evaluateCommitWithEnvelope
      witnessEnvelope witnessProposalRound witnessValidCert witnessTimeoutReceiptClock =
      .RECONCILIATION_REQUIRED := by
  decide

end Arkhe.DistributedCommit
