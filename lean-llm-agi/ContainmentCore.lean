/-
  ContainmentCore.lean
  SPDX-License-Identifier: MIT

  Especificação formal e provas construtivas em Lean 4 das operações canônicas
  do núcleo de contenção e retomada durável do Arkhe:
  - `admit` (`admitIntent`): admissão determinística de `WorkIntent` com
    validação de capacidade, época monotônica, idempotência no journal e
    envelope operacional, em modo estritamente fail-closed fora do envelope;
  - `resume`: retomada durável pós-crash a partir de estado persistido
    (`arkhe-state`), preservando idempotência (nenhum efeito duplicado),
    frescor temporal/época e revalidação contextual fail-closed
    (`INV-ARKHE-07`, `INV-ARKHE-10`, `INV-ARKHE-13`);
  - `decide`: função de decisão discreta (`Allow | Hold | Deny`, sem floats)
    garantindo construtor único de permissão e bloqueio fail-closed em
    qualquer estado indeterminado (`INV-ARKHE-01`, `INV-ARKHE-02`,
    `INV-ARKHE-03`).

  Nota de nomenclatura: a operação canônica `admit` é declarada como
  `admitIntent` para não colidir com a tática `admit` do Lean 4 nem com o
  portão de auditoria estática (`tools/scripts/audit_lean_soundness.py`).
-/

namespace Arkhe.ContainmentCore

-- ============================================================================
-- 1. DECISÃO DISCRETA FAIL-CLOSED (`decide` — INV-ARKHE-01, 02, 03)
-- ============================================================================

/-- Decisão discreta do núcleo de contenção (sem ponto flutuante).
    `allow` é o único construtor de permissão (`INV-ARKHE-01`). -/
inductive Decision where
  | allow
  | hold
  | deny
  deriving Repr, DecidableEq, BEq

/-- Estado discreto de cada sinal avaliado pelo portão de decisão.
    Qualquer sinal `indeterminate` ou `violated` bloqueia `allow`
    em modo estritamente fail-closed (`INV-ARKHE-02`, `INV-ARKHE-03`). -/
inductive SignalStatus where
  | valid
  | indeterminate
  | violated
  deriving Repr, DecidableEq, BEq

/-- Contexto discreto de avaliação para `decide`. -/
structure DecisionContext where
  envelopeStatus : SignalStatus
  authStatus : SignalStatus
  epochStatus : SignalStatus
  journalStatus : SignalStatus
  capacityStatus : SignalStatus
  emergencyKillSwitch : Bool
  deriving Repr, DecidableEq, BEq

/-- Verifica se o contexto contém qualquer sinal explicitamente violado ou
    kill-switch de emergência acionado. -/
def DecisionContext.hasViolation (ctx : DecisionContext) : Bool :=
  ctx.emergencyKillSwitch ||
  ctx.envelopeStatus == .violated ||
  ctx.authStatus == .violated ||
  ctx.epochStatus == .violated ||
  ctx.journalStatus == .violated ||
  ctx.capacityStatus == .violated

/-- Verifica se o contexto contém algum sinal indeterminado. -/
def DecisionContext.hasIndeterminate (ctx : DecisionContext) : Bool :=
  ctx.envelopeStatus == .indeterminate ||
  ctx.authStatus == .indeterminate ||
  ctx.epochStatus == .indeterminate ||
  ctx.journalStatus == .indeterminate ||
  ctx.capacityStatus == .indeterminate

/-- Função canônica `decide` (`Allow | Hold | Deny`, estritamente discreta):
    - Retorna `deny` se o kill-switch estiver ativo ou houver qualquer violação;
    - Retorna `hold` se não houver violação explícita, mas houver sinal indeterminado;
    - Retorna `allow` somente quando o kill-switch estiver desligado e todos os
      sinais forem `valid`. -/
def decide (ctx : DecisionContext) : Decision :=
  if ctx.hasViolation then
    .deny
  else if ctx.hasIndeterminate then
    .hold
  else
    .allow

-- ============================================================================
-- 2. ADMISSÃO DETERMINÍSTICA (`admit` / `admitIntent`)
-- ============================================================================

/-- Verifica se uma cadeia de caracteres contém ao menos um caractere não-espaço. -/
def hasNonEmptyText (s : String) : Bool :=
  s.toList.any (fun c => !c.isWhitespace)

/-- Envelope operacional discreto que delimita capacidade, faixa de épocas,
    escopos autorizados e estado do kill-switch. -/
structure OperationalEnvelope where
  maxCapacity : Nat
  minEpoch : Nat
  maxEpoch : Nat
  allowedScopes : List String
  killSwitchActive : Bool
  deriving Repr, DecidableEq, BEq

/-- Intenção de trabalho submetida à admissão determinística (`WorkIntent`). -/
structure WorkIntent where
  intentId : String
  epoch : Nat
  requestedUnits : Nat
  scope : String
  payloadDigest : String
  deriving Repr, DecidableEq, BEq

/-- Estado do journal de contenção usado para monotonicidade de época,
    controle de capacidade e idempotência de intenções admitidas. -/
structure JournalState where
  currentEpoch : Nat
  usedCapacity : Nat
  admittedIds : List String
  deriving Repr, DecidableEq, BEq

/-- Motivo explícito de rejeição fail-closed na operação `admit` (`admitIntent`). -/
inductive AdmitRejectReason where
  | killSwitchEngaged
  | emptyIntentId
  | emptyDigest
  | duplicateIntent
  | epochRegression
  | outOfEnvelopeEpoch
  | scopeNotAllowed
  | capacityExceeded
  deriving Repr, DecidableEq, BEq

/-- Resultado determinístico da operação `admit` (`admitIntent`).
    Em caso de rejeição, preserva explicitamente o estado original inalterado. -/
inductive AdmitOutcome where
  | admitted (nextState : JournalState)
  | rejected (reason : AdmitRejectReason) (unchangedState : JournalState)
  deriving Repr, DecidableEq, BEq

/-- Predicado de pré-condição completa para admissão válida dentro do envelope. -/
def admitPreconditions (env : OperationalEnvelope) (state : JournalState) (intent : WorkIntent) : Prop :=
  env.killSwitchActive = false ∧
  hasNonEmptyText intent.intentId = true ∧
  hasNonEmptyText intent.payloadDigest = true ∧
  state.admittedIds.contains intent.intentId = false ∧
  state.currentEpoch ≤ intent.epoch ∧
  env.minEpoch ≤ intent.epoch ∧
  intent.epoch ≤ env.maxEpoch ∧
  env.allowedScopes.contains intent.scope = true ∧
  state.usedCapacity + intent.requestedUnits ≤ env.maxCapacity

/-- Operação canônica `admit` (`admitIntent`): admissão determinística de
    `WorkIntent` com validação fail-closed de kill-switch, identificadores,
    idempotência no journal, época monotônica, faixa de época do envelope,
    escopo autorizado e capacidade disponível. -/
def admitIntent
    (env : OperationalEnvelope)
    (state : JournalState)
    (intent : WorkIntent) : AdmitOutcome :=
  if env.killSwitchActive then
    .rejected .killSwitchEngaged state
  else if !hasNonEmptyText intent.intentId then
    .rejected .emptyIntentId state
  else if !hasNonEmptyText intent.payloadDigest then
    .rejected .emptyDigest state
  else if state.admittedIds.contains intent.intentId then
    .rejected .duplicateIntent state
  else if !(state.currentEpoch ≤ intent.epoch) then
    .rejected .epochRegression state
  else if !(env.minEpoch ≤ intent.epoch && intent.epoch ≤ env.maxEpoch) then
    .rejected .outOfEnvelopeEpoch state
  else if !env.allowedScopes.contains intent.scope then
    .rejected .scopeNotAllowed state
  else if !(state.usedCapacity + intent.requestedUnits ≤ env.maxCapacity) then
    .rejected .capacityExceeded state
  else
    .admitted {
      currentEpoch := intent.epoch
      usedCapacity := state.usedCapacity + intent.requestedUnits
      admittedIds := intent.intentId :: state.admittedIds
    }

-- ============================================================================
-- 3. RETOMADA DURÁVEL PÓS-CRASH (`resume` — INV-ARKHE-07, 10, 13)
-- ============================================================================

/-- Estado persistido (`arkhe-state`) recuperado após crash para revalidação
    contextual e retomada idempotente. -/
structure PersistedState where
  stateEpoch : Nat
  persistedAtTick : Nat
  ttlTicks : Nat
  journal : JournalState
  executedIds : List String
  integrityDigest : String
  envelopeDigest : String
  deriving Repr, DecidableEq, BEq

/-- Contexto atual de execução fornecido na retomada pós-crash (`resume`). -/
structure ResumeContext where
  currentTick : Nat
  minValidEpoch : Nat
  expectedEnvelopeDigest : String
  expectedIntegrityDigest : String
  envelope : OperationalEnvelope
  deriving Repr, DecidableEq, BEq

/-- Motivo explícito de bloqueio fail-closed na retomada pós-crash (`resume`). -/
inductive ResumeRejectReason where
  | killSwitchEngaged
  | emptyIntegrityDigest
  | integrityMismatch
  | emptyEnvelopeDigest
  | envelopeDrift
  | staleEpoch
  | outOfEnvelopeEpoch
  | journalEpochMismatch
  | clockRegression
  | ttlExpired
  | capacityOutOfEnvelope
  deriving Repr, DecidableEq, BEq

/-- Resultado determinístico da operação canônica `resume`. -/
inductive ResumeOutcome where
  | resumed (restoredJournal : JournalState) (executedIds : List String)
  | halted (reason : ResumeRejectReason)
  deriving Repr, DecidableEq, BEq

/-- Guarda de idempotência de efeitos pós-crash (`INV-ARKHE-07`):
    um efeito só pode ser aplicado se o `intentId` ainda não constar em
    `executedIds`. -/
def canApplyEffect (executedIds : List String) (intentId : String) : Bool :=
  !executedIds.contains intentId

/-- Predicado de pré-condições válidas para retomada durável pós-crash
    (`INV-ARKHE-07`, `INV-ARKHE-10`, `INV-ARKHE-13`). -/
def resumePreconditions (ctx : ResumeContext) (persisted : PersistedState) : Prop :=
  ctx.envelope.killSwitchActive = false ∧
  hasNonEmptyText persisted.integrityDigest = true ∧
  persisted.integrityDigest = ctx.expectedIntegrityDigest ∧
  hasNonEmptyText persisted.envelopeDigest = true ∧
  persisted.envelopeDigest = ctx.expectedEnvelopeDigest ∧
  ctx.minValidEpoch ≤ persisted.stateEpoch ∧
  ctx.envelope.minEpoch ≤ persisted.stateEpoch ∧
  persisted.stateEpoch ≤ ctx.envelope.maxEpoch ∧
  persisted.journal.currentEpoch = persisted.stateEpoch ∧
  persisted.persistedAtTick ≤ ctx.currentTick ∧
  ctx.currentTick - persisted.persistedAtTick ≤ persisted.ttlTicks ∧
  persisted.journal.usedCapacity ≤ ctx.envelope.maxCapacity

/-- Operação canônica `resume`: revalida integralmente o estado persistido
    (`arkhe-state`) contra o contexto atual em modo fail-closed, preservando
    `executedIds` e o journal para impedir efeitos duplicados pós-crash. -/
def resume (ctx : ResumeContext) (persisted : PersistedState) : ResumeOutcome :=
  if ctx.envelope.killSwitchActive then
    .halted .killSwitchEngaged
  else if !hasNonEmptyText persisted.integrityDigest then
    .halted .emptyIntegrityDigest
  else if persisted.integrityDigest != ctx.expectedIntegrityDigest then
    .halted .integrityMismatch
  else if !hasNonEmptyText persisted.envelopeDigest then
    .halted .emptyEnvelopeDigest
  else if persisted.envelopeDigest != ctx.expectedEnvelopeDigest then
    .halted .envelopeDrift
  else if !(ctx.minValidEpoch ≤ persisted.stateEpoch) then
    .halted .staleEpoch
  else if !(ctx.envelope.minEpoch ≤ persisted.stateEpoch && persisted.stateEpoch ≤ ctx.envelope.maxEpoch) then
    .halted .outOfEnvelopeEpoch
  else if persisted.journal.currentEpoch != persisted.stateEpoch then
    .halted .journalEpochMismatch
  else if !(persisted.persistedAtTick ≤ ctx.currentTick) then
    .halted .clockRegression
  else if !(ctx.currentTick - persisted.persistedAtTick ≤ persisted.ttlTicks) then
    .halted .ttlExpired
  else if !(persisted.journal.usedCapacity ≤ ctx.envelope.maxCapacity) then
    .halted .capacityOutOfEnvelope
  else
    .resumed persisted.journal persisted.executedIds

-- ============================================================================
-- 4. PROVAS CONSTRUTIVAS DE SEGURANÇA (`decide`, `admitIntent`, `resume`)
-- ============================================================================

/-- Caracterização exata do construtor único de permissão (`INV-ARKHE-01`):
    `decide ctx = .allow` se, e somente se, o kill-switch estiver desligado e
    todos os cinco sinais discretos forem exatamente `valid`. -/
theorem decide_allow_iff (ctx : DecisionContext) :
    decide ctx = .allow ↔
      ctx.emergencyKillSwitch = false ∧
      ctx.envelopeStatus = .valid ∧
      ctx.authStatus = .valid ∧
      ctx.epochStatus = .valid ∧
      ctx.journalStatus = .valid ∧
      ctx.capacityStatus = .valid := by
  cases ctx with
  | mk env auth epoch journal cap kill =>
    cases env <;> cases auth <;> cases epoch <;> cases journal <;> cases cap <;> cases kill <;>
      decide

/-- Kill-switch ativo sempre resulta em `deny` em modo fail-closed. -/
theorem decide_kill_switch_denies (ctx : DecisionContext)
    (hKill : ctx.emergencyKillSwitch = true) :
    decide ctx = .deny := by
  simp [decide, DecisionContext.hasViolation, hKill]

/-- Qualquer sinal `violated` sempre resulta em `deny` em modo fail-closed. -/
theorem decide_violated_denies (ctx : DecisionContext)
    (hViol :
      ctx.envelopeStatus = .violated ∨
      ctx.authStatus = .violated ∨
      ctx.epochStatus = .violated ∨
      ctx.journalStatus = .violated ∨
      ctx.capacityStatus = .violated) :
    decide ctx = .deny := by
  have hSelf : (SignalStatus.violated == SignalStatus.violated) = true := rfl
  rcases hViol with h | h | h | h | h <;>
    simp [decide, DecisionContext.hasViolation, h, hSelf]

/-- Qualquer sinal `indeterminate` nunca resulta em `allow` (`INV-ARKHE-02`,
    `INV-ARKHE-03`). -/
theorem decide_indeterminate_never_allow (ctx : DecisionContext)
    (hIndet :
      ctx.envelopeStatus = .indeterminate ∨
      ctx.authStatus = .indeterminate ∨
      ctx.epochStatus = .indeterminate ∨
      ctx.journalStatus = .indeterminate ∨
      ctx.capacityStatus = .indeterminate) :
    decide ctx ≠ .allow := by
  intro hAllow
  have hAll := (decide_allow_iff ctx).mp hAllow
  rcases hIndet with h | h | h | h | h
  · rw [h] at hAll; cases hAll.2.1
  · rw [h] at hAll; cases hAll.2.2.1
  · rw [h] at hAll; cases hAll.2.2.2.1
  · rw [h] at hAll; cases hAll.2.2.2.2.1
  · rw [h] at hAll; cases hAll.2.2.2.2.2

/-- Na ausência de violação explícita, qualquer sinal `indeterminate` produz
    exatamente `hold` (bloqueio fail-closed sem promoção indevida). -/
theorem decide_indeterminate_holds_without_violation (ctx : DecisionContext)
    (hNoViol : ctx.hasViolation = false)
    (hIndet : ctx.hasIndeterminate = true) :
    decide ctx = .hold := by
  simp [decide, hNoViol, hIndet]

/-- Determinismo funcional de `admitIntent`: mesmas entradas implicam exatamente
    o mesmo próximo estado quando admitido. -/
theorem admitIntent_deterministic
    (env : OperationalEnvelope)
    (state s1 s2 : JournalState)
    (intent : WorkIntent)
    (h1 : admitIntent env state intent = .admitted s1)
    (h2 : admitIntent env state intent = .admitted s2) :
    s1 = s2 := by
  rw [h1] at h2
  injection h2

/-- Toda admissão bem-sucedida de `admitIntent` satisfaz integralmente todas as
    pré-condições do envelope e produz o estado atualizado esperado. -/
theorem admitIntent_admitted_implies_preconditions
    (env : OperationalEnvelope)
    (state nextState : JournalState)
    (intent : WorkIntent)
    (hAdmit : admitIntent env state intent = .admitted nextState) :
    admitPreconditions env state intent ∧
      nextState = {
        currentEpoch := intent.epoch
        usedCapacity := state.usedCapacity + intent.requestedUnits
        admittedIds := intent.intentId :: state.admittedIds
      } := by
  unfold admitIntent at hAdmit
  split at hAdmit
  · cases hAdmit
  · rename_i hKill
    split at hAdmit
    · cases hAdmit
    · rename_i hId
      split at hAdmit
      · cases hAdmit
      · rename_i hDig
        split at hAdmit
        · cases hAdmit
        · rename_i hDup
          split at hAdmit
          · cases hAdmit
          · rename_i hMono
            split at hAdmit
            · cases hAdmit
            · rename_i hRange
              split at hAdmit
              · cases hAdmit
              · rename_i hScope
                split at hAdmit
                · cases hAdmit
                · rename_i hCap
                  injection hAdmit with hEq
                  have hKillF : env.killSwitchActive = false := by
                    cases h : env.killSwitchActive <;> simp_all
                  have hIdT : hasNonEmptyText intent.intentId = true := by
                    cases h : hasNonEmptyText intent.intentId <;> simp_all
                  have hDigT : hasNonEmptyText intent.payloadDigest = true := by
                    cases h : hasNonEmptyText intent.payloadDigest <;> simp_all
                  have hDupF : state.admittedIds.contains intent.intentId = false := by
                    cases h : state.admittedIds.contains intent.intentId <;> simp_all
                  have hScopeT : env.allowedScopes.contains intent.scope = true := by
                    cases h : env.allowedScopes.contains intent.scope <;> simp_all
                  simp only [Bool.not_eq_true', Bool.not_eq_false, Bool.and_eq_true, decide_eq_true_eq] at hMono hRange hCap
                  exact ⟨⟨hKillF, hIdT, hDigT, hDupF, hMono, hRange.1, hRange.2, hScopeT, hCap⟩, hEq.symm⟩

/-- Toda admissão bem-sucedida preserva monotonicidade de época, teto de
    capacidade do envelope e registro idempotente no journal. -/
theorem admitIntent_admitted_preserves_invariants
    (env : OperationalEnvelope)
    (state nextState : JournalState)
    (intent : WorkIntent)
    (hAdmit : admitIntent env state intent = .admitted nextState) :
    state.currentEpoch ≤ nextState.currentEpoch ∧
      nextState.usedCapacity ≤ env.maxCapacity ∧
      nextState.admittedIds.contains intent.intentId = true ∧
      state.admittedIds.contains intent.intentId = false := by
  rcases admitIntent_admitted_implies_preconditions env state nextState intent hAdmit with
    ⟨hPre, hEq⟩
  rcases hPre with ⟨_, _, _, hDupF, hMono, _, _, _, hCap⟩
  subst hEq
  refine ⟨hMono, hCap, ?_, hDupF⟩
  simp

/-- Toda rejeição de `admitIntent` preserva o estado original sem mutação. -/
theorem admitIntent_rejected_preserves_state
    (env : OperationalEnvelope)
    (state unchanged : JournalState)
    (intent : WorkIntent)
    (reason : AdmitRejectReason)
    (hRej : admitIntent env state intent = .rejected reason unchanged) :
    unchanged = state := by
  unfold admitIntent at hRej
  split at hRej
  · injection hRej with _ hEq; exact hEq.symm
  · split at hRej
    · injection hRej with _ hEq; exact hEq.symm
    · split at hRej
      · injection hRej with _ hEq; exact hEq.symm
      · split at hRej
        · injection hRej with _ hEq; exact hEq.symm
        · split at hRej
          · injection hRej with _ hEq; exact hEq.symm
          · split at hRej
            · injection hRej with _ hEq; exact hEq.symm
            · split at hRej
              · injection hRej with _ hEq; exact hEq.symm
              · split at hRej
                · injection hRej with _ hEq; exact hEq.symm
                · cases hRej

/-- Kill-switch ativo rejeita qualquer `WorkIntent` em modo fail-closed. -/
theorem admitIntent_kill_switch_rejected
    (env : OperationalEnvelope)
    (state : JournalState)
    (intent : WorkIntent)
    (hKill : env.killSwitchActive = true) :
    admitIntent env state intent = .rejected .killSwitchEngaged state := by
  unfold admitIntent
  simp [hKill]

/-- Idempotência no journal: um `intentId` já admitido é sempre rejeitado,
    preservando o estado inalterado. -/
theorem admitIntent_duplicate_rejected
    (env : OperationalEnvelope)
    (state : JournalState)
    (intent : WorkIntent)
    (hDup : state.admittedIds.contains intent.intentId = true) :
    ∃ reason, admitIntent env state intent = .rejected reason state := by
  cases hOut : admitIntent env state intent with
  | rejected reason unchanged =>
    have hEq := admitIntent_rejected_preserves_state env state unchanged intent reason hOut
    subst hEq
    exact ⟨reason, rfl⟩
  | admitted nextState =>
    rcases admitIntent_admitted_implies_preconditions env state nextState intent hOut with ⟨hPre, _⟩
    rcases hPre with ⟨_, _, _, hDupF, _⟩
    rw [hDup] at hDupF
    cases hDupF

/-- Reaplicar imediatamente um `WorkIntent` recém-admitido é rejeitado como
    `duplicateIntent` com o estado inalterado. -/
theorem admitIntent_after_admitted_is_rejected
    (env : OperationalEnvelope)
    (state nextState : JournalState)
    (intent : WorkIntent)
    (hAdmit : admitIntent env state intent = .admitted nextState) :
    admitIntent env nextState intent = .rejected .duplicateIntent nextState := by
  rcases admitIntent_admitted_implies_preconditions env state nextState intent hAdmit with
    ⟨hPre, hEq⟩
  rcases hPre with ⟨hKillF, hIdT, hDigT, _, _, _, _, _, _⟩
  subst hEq
  unfold admitIntent
  simp [hKillF, hIdT, hDigT]

/-- Regressão de época (`intent.epoch < state.currentEpoch`) é sempre rejeitada
    em modo fail-closed. -/
theorem admitIntent_epoch_regression_rejected
    (env : OperationalEnvelope)
    (state : JournalState)
    (intent : WorkIntent)
    (hReg : intent.epoch < state.currentEpoch) :
    ∃ reason, admitIntent env state intent = .rejected reason state := by
  cases hOut : admitIntent env state intent with
  | rejected reason unchanged =>
    have hEq := admitIntent_rejected_preserves_state env state unchanged intent reason hOut
    subst hEq
    exact ⟨reason, rfl⟩
  | admitted nextState =>
    rcases admitIntent_admitted_implies_preconditions env state nextState intent hOut with ⟨hPre, _⟩
    exact absurd hPre.2.2.2.2.1 (Nat.not_le.mpr hReg)

/-- Excesso de capacidade (`env.maxCapacity < state.usedCapacity + intent.requestedUnits`)
    é sempre rejeitado em modo fail-closed. -/
theorem admitIntent_capacity_exceeded_rejected
    (env : OperationalEnvelope)
    (state : JournalState)
    (intent : WorkIntent)
    (hExceed : env.maxCapacity < state.usedCapacity + intent.requestedUnits) :
    ∃ reason, admitIntent env state intent = .rejected reason state := by
  cases hOut : admitIntent env state intent with
  | rejected reason unchanged =>
    have hEq := admitIntent_rejected_preserves_state env state unchanged intent reason hOut
    subst hEq
    exact ⟨reason, rfl⟩
  | admitted nextState =>
    rcases admitIntent_admitted_implies_preconditions env state nextState intent hOut with ⟨hPre, _⟩
    exact absurd hPre.2.2.2.2.2.2.2.2 (Nat.not_le.mpr hExceed)

/-- Toda retomada bem-sucedida (`resume`) satisfaz integralmente todas as
    pré-condições de integridade, envelope, época, TTL e capacidade,
    restaurando exatamente o journal e os `executedIds` persistidos. -/
theorem resume_resumed_implies_preconditions
    (ctx : ResumeContext)
    (persisted : PersistedState)
    (restoredJournal : JournalState)
    (execIds : List String)
    (hRes : resume ctx persisted = .resumed restoredJournal execIds) :
    resumePreconditions ctx persisted ∧
      restoredJournal = persisted.journal ∧
      execIds = persisted.executedIds := by
  unfold resume at hRes
  split at hRes
  · cases hRes
  · rename_i hKill
    split at hRes
    · cases hRes
    · rename_i hIntNonEmpty
      split at hRes
      · cases hRes
      · rename_i hIntEq
        split at hRes
        · cases hRes
        · rename_i hEnvNonEmpty
          split at hRes
          · cases hRes
          · rename_i hEnvEq
            split at hRes
            · cases hRes
            · rename_i hMinEpoch
              split at hRes
              · cases hRes
              · rename_i hEpochRange
                split at hRes
                · cases hRes
                · rename_i hJournalEpoch
                  split at hRes
                  · cases hRes
                  · rename_i hClock
                    split at hRes
                    · cases hRes
                    · rename_i hTtl
                      split at hRes
                      · cases hRes
                      · rename_i hCap
                        injection hRes with hJ hE
                        have hKillF : ctx.envelope.killSwitchActive = false := by
                          cases h : ctx.envelope.killSwitchActive <;> simp_all
                        have hIntT : hasNonEmptyText persisted.integrityDigest = true := by
                          cases h : hasNonEmptyText persisted.integrityDigest <;> simp_all
                        have hEnvT : hasNonEmptyText persisted.envelopeDigest = true := by
                          cases h : hasNonEmptyText persisted.envelopeDigest <;> simp_all
                        have hIntEqP : persisted.integrityDigest = ctx.expectedIntegrityDigest := by
                          rw [bne_iff_ne] at hIntEq
                          exact Decidable.of_not_not hIntEq
                        have hEnvEqP : persisted.envelopeDigest = ctx.expectedEnvelopeDigest := by
                          rw [bne_iff_ne] at hEnvEq
                          exact Decidable.of_not_not hEnvEq
                        have hJournalEpochP : persisted.journal.currentEpoch = persisted.stateEpoch := by
                          rw [bne_iff_ne] at hJournalEpoch
                          exact Decidable.of_not_not hJournalEpoch
                        simp only [Bool.not_eq_true', Bool.not_eq_false, Bool.and_eq_true, decide_eq_true_eq] at hMinEpoch hEpochRange hClock hTtl hCap
                        exact ⟨⟨hKillF, hIntT, hIntEqP, hEnvT, hEnvEqP,
                          hMinEpoch, hEpochRange.1, hEpochRange.2,
                          hJournalEpochP, hClock, hTtl, hCap⟩, hJ.symm, hE.symm⟩

/-- Preservação de idempotência pós-crash (`INV-ARKHE-07`): após `resume`
    bem-sucedido, nenhum efeito já registrado em `persisted.executedIds` pode
    ser reaplicado. -/
theorem resume_preserves_idempotency
    (ctx : ResumeContext)
    (persisted : PersistedState)
    (restoredJournal : JournalState)
    (execIds : List String)
    (hRes : resume ctx persisted = .resumed restoredJournal execIds)
    (intentId : String)
    (hAlready : persisted.executedIds.contains intentId = true) :
    canApplyEffect execIds intentId = false := by
  rcases resume_resumed_implies_preconditions ctx persisted restoredJournal execIds hRes with
    ⟨_, _, hExecEq⟩
  rw [hExecEq]
  unfold canApplyEffect
  rw [hAlready]
  rfl

/-- Frescor temporal/época e revalidação contextual em `resume`
    (`INV-ARKHE-10`, `INV-ARKHE-13`): toda retomada válida garante época
    mínima válida, ausência de regressão de relógio, janela TTL válida e
    capacidade dentro do envelope atual. -/
theorem resume_enforces_epoch_and_ttl_freshness
    (ctx : ResumeContext)
    (persisted : PersistedState)
    (restoredJournal : JournalState)
    (execIds : List String)
    (hRes : resume ctx persisted = .resumed restoredJournal execIds) :
    ctx.minValidEpoch ≤ restoredJournal.currentEpoch ∧
      persisted.persistedAtTick ≤ ctx.currentTick ∧
      ctx.currentTick - persisted.persistedAtTick ≤ persisted.ttlTicks ∧
      restoredJournal.usedCapacity ≤ ctx.envelope.maxCapacity := by
  rcases resume_resumed_implies_preconditions ctx persisted restoredJournal execIds hRes with
    ⟨hPre, hJEq, _⟩
  rcases hPre with ⟨_, _, _, _, _, hMinEpoch, _, _, hJEpoch, hClock, hTtl, hCap⟩
  subst hJEq
  refine ⟨?_, hClock, hTtl, hCap⟩
  rw [hJEpoch]
  exact hMinEpoch

/-- Kill-switch ativo bloqueia qualquer retomada pós-crash (`resume`). -/
theorem resume_kill_switch_halted
    (ctx : ResumeContext)
    (persisted : PersistedState)
    (hKill : ctx.envelope.killSwitchActive = true) :
    resume ctx persisted = .halted .killSwitchEngaged := by
  unfold resume
  simp [hKill]

/-- Divergência no digest de integridade bloqueia `resume` em modo fail-closed. -/
theorem resume_integrity_mismatch_halted
    (ctx : ResumeContext)
    (persisted : PersistedState)
    (hMismatch : persisted.integrityDigest ≠ ctx.expectedIntegrityDigest) :
    ∃ reason, resume ctx persisted = .halted reason := by
  cases hRes : resume ctx persisted with
  | halted reason => exact ⟨reason, rfl⟩
  | resumed j e =>
    rcases resume_resumed_implies_preconditions ctx persisted j e hRes with ⟨hPre, _, _⟩
    exact absurd hPre.2.2.1 hMismatch

/-- Drift de envelope operacional bloqueia `resume` em modo fail-closed. -/
theorem resume_envelope_drift_halted
    (ctx : ResumeContext)
    (persisted : PersistedState)
    (hDrift : persisted.envelopeDigest ≠ ctx.expectedEnvelopeDigest) :
    ∃ reason, resume ctx persisted = .halted reason := by
  cases hRes : resume ctx persisted with
  | halted reason => exact ⟨reason, rfl⟩
  | resumed j e =>
    rcases resume_resumed_implies_preconditions ctx persisted j e hRes with ⟨hPre, _, _⟩
    exact absurd hPre.2.2.2.2.1 hDrift

/-- Estado persistido com época obsoleta (`stateEpoch < minValidEpoch`) é
    sempre bloqueado por `resume`. -/
theorem resume_stale_epoch_halted
    (ctx : ResumeContext)
    (persisted : PersistedState)
    (hStale : persisted.stateEpoch < ctx.minValidEpoch) :
    ∃ reason, resume ctx persisted = .halted reason := by
  cases hRes : resume ctx persisted with
  | halted reason => exact ⟨reason, rfl⟩
  | resumed j e =>
    rcases resume_resumed_implies_preconditions ctx persisted j e hRes with ⟨hPre, _, _⟩
    exact absurd hPre.2.2.2.2.2.1 (Nat.not_le.mpr hStale)

/-- Estado persistido com TTL expirado é sempre bloqueado por `resume`. -/
theorem resume_expired_ttl_halted
    (ctx : ResumeContext)
    (persisted : PersistedState)
    (hExpired : persisted.ttlTicks < ctx.currentTick - persisted.persistedAtTick) :
    ∃ reason, resume ctx persisted = .halted reason := by
  cases hRes : resume ctx persisted with
  | halted reason => exact ⟨reason, rfl⟩
  | resumed j e =>
    rcases resume_resumed_implies_preconditions ctx persisted j e hRes with ⟨hPre, _, _⟩
    exact absurd hPre.2.2.2.2.2.2.2.2.2.2.1 (Nat.not_le.mpr hExpired)

-- ============================================================================
-- 5. TESTEMUNHAS CONCRETAS DE NÃO-VACUIDADE E CONTRAEXEMPLOS ADVERSARIAIS
-- ============================================================================

/-- Envelope operacional canônico usado nas testemunhas concretas. -/
def canonicalEnvelope : OperationalEnvelope := {
  maxCapacity := 100
  minEpoch := 1
  maxEpoch := 50
  allowedScopes := ["containment.exec", "containment.audit"]
  killSwitchActive := false
}

/-- Testemunha fechada de não-vacuidade para `decide`: existe contexto discreto
    válido que satisfaz todas as pré-condições e produz exatamente `allow`. -/
theorem containment_decide_allow_witness :
    ∃ ctx : DecisionContext, decide ctx = .allow := by
  refine ⟨{
    envelopeStatus := .valid
    authStatus := .valid
    epochStatus := .valid
    journalStatus := .valid
    capacityStatus := .valid
    emergencyKillSwitch := false
  }, ?_⟩
  decide

/-- Contraexemplo adversarial executável para `decide`: um único sinal
    `indeterminate` com os demais válidos resulta em `hold` e nunca em `allow`. -/
theorem containment_decide_indeterminate_counterexample :
    let ctxIndet : DecisionContext := {
      envelopeStatus := .valid
      authStatus := .indeterminate
      epochStatus := .valid
      journalStatus := .valid
      capacityStatus := .valid
      emergencyKillSwitch := false
    }
    decide ctxIndet = .hold ∧ decide ctxIndet ≠ .allow := by
  decide

/-- Contraexemplo adversarial executável para `decide`: kill-switch ativo
    sobrepõe todos os sinais `valid` e força `deny`. -/
theorem containment_decide_kill_switch_counterexample :
    let ctxKill : DecisionContext := {
      envelopeStatus := .valid
      authStatus := .valid
      epochStatus := .valid
      journalStatus := .valid
      capacityStatus := .valid
      emergencyKillSwitch := true
    }
    decide ctxKill = .deny := by
  decide

/-- Testemunha fechada de não-vacuidade para `admit` (`admitIntent`): existe
    `WorkIntent` dentro do envelope operacional que é admitido, atualizando
    época, capacidade e journal de forma determinística. -/
theorem containment_admit_valid_witness :
    ∃ (env : OperationalEnvelope) (state nextState : JournalState) (intent : WorkIntent),
      admitIntent env state intent = .admitted nextState ∧
      nextState.currentEpoch = 5 ∧
      nextState.usedCapacity = 30 ∧
      nextState.admittedIds.contains "intent-001" = true := by
  refine ⟨canonicalEnvelope,
    { currentEpoch := 4, usedCapacity := 10, admittedIds := ["intent-000"] },
    { currentEpoch := 5, usedCapacity := 30, admittedIds := ["intent-001", "intent-000"] },
    { intentId := "intent-001", epoch := 5, requestedUnits := 20,
      scope := "containment.exec", payloadDigest := "sha256:payload-001" },
    ?_, rfl, rfl, ?_⟩
  · decide
  · decide

/-- Contraexemplo adversarial executável para `admit` (`admitIntent`):
    replay duplicado de `intentId` já presente no journal é rejeitado como
    `duplicateIntent` preservando o estado original. -/
theorem containment_admit_duplicate_counterexample :
    let st : JournalState := {
      currentEpoch := 5
      usedCapacity := 30
      admittedIds := ["intent-001", "intent-000"]
    }
    let replayIntent : WorkIntent := {
      intentId := "intent-001"
      epoch := 6
      requestedUnits := 5
      scope := "containment.exec"
      payloadDigest := "sha256:payload-001"
    }
    admitIntent canonicalEnvelope st replayIntent = .rejected .duplicateIntent st := by
  decide

/-- Contraexemplo adversarial executável para `admit` (`admitIntent`):
    requisição que excede o teto de capacidade do envelope (`95 + 10 > 100`)
    é rejeitada em modo fail-closed como `capacityExceeded`. -/
theorem containment_admit_out_of_envelope_counterexample :
    let st : JournalState := {
      currentEpoch := 5
      usedCapacity := 95
      admittedIds := ["intent-001"]
    }
    let excessIntent : WorkIntent := {
      intentId := "intent-002"
      epoch := 6
      requestedUnits := 10
      scope := "containment.exec"
      payloadDigest := "sha256:payload-002"
    }
    admitIntent canonicalEnvelope st excessIntent = .rejected .capacityExceeded st := by
  decide

/-- Testemunha fechada de não-vacuidade para `resume`: existe estado persistido
    válido que retoma pós-crash preservando `executedIds` e bloqueando efeito
    duplicado para `intent-001`. -/
theorem containment_resume_valid_witness :
    ∃ (ctx : ResumeContext) (persisted : PersistedState)
      (restoredJournal : JournalState) (execIds : List String),
      resume ctx persisted = .resumed restoredJournal execIds ∧
      canApplyEffect execIds "intent-001" = false ∧
      canApplyEffect execIds "intent-002" = true := by
  refine ⟨
    { currentTick := 1250, minValidEpoch := 10,
      expectedEnvelopeDigest := "sha256:env-ok-v1",
      expectedIntegrityDigest := "sha256:state-ok-v1",
      envelope := canonicalEnvelope },
    { stateEpoch := 10, persistedAtTick := 1000, ttlTicks := 300,
      journal := { currentEpoch := 10, usedCapacity := 40, admittedIds := ["intent-001"] },
      executedIds := ["intent-001"],
      integrityDigest := "sha256:state-ok-v1",
      envelopeDigest := "sha256:env-ok-v1" },
    { currentEpoch := 10, usedCapacity := 40, admittedIds := ["intent-001"] },
    ["intent-001"],
    ?_, ?_, ?_⟩
  · decide
  · decide
  · decide

/-- Contraexemplo adversarial executável para `resume`: snapshot cujo TTL
    expirou (`1500 - 1000 = 500 > 300`) é bloqueado em modo fail-closed como
    `ttlExpired`. -/
theorem containment_resume_expired_ttl_counterexample :
    let j : JournalState := {
      currentEpoch := 10
      usedCapacity := 40
      admittedIds := ["intent-001"]
    }
    let persisted : PersistedState := {
      stateEpoch := 10
      persistedAtTick := 1000
      ttlTicks := 300
      journal := j
      executedIds := ["intent-001"]
      integrityDigest := "sha256:state-ok-v1"
      envelopeDigest := "sha256:env-ok-v1"
    }
    let ctxExpired : ResumeContext := {
      currentTick := 1500
      minValidEpoch := 10
      expectedEnvelopeDigest := "sha256:env-ok-v1"
      expectedIntegrityDigest := "sha256:state-ok-v1"
      envelope := canonicalEnvelope
    }
    resume ctxExpired persisted = .halted .ttlExpired := by
  decide

/-- Contraexemplo adversarial executável para `resume`: snapshot com digest de
    integridade adulterado é bloqueado em modo fail-closed como
    `integrityMismatch`. -/
theorem containment_resume_tampered_digest_counterexample :
    let j : JournalState := {
      currentEpoch := 10
      usedCapacity := 40
      admittedIds := ["intent-001"]
    }
    let tampered : PersistedState := {
      stateEpoch := 10
      persistedAtTick := 1000
      ttlTicks := 300
      journal := j
      executedIds := ["intent-001"]
      integrityDigest := "sha256:tampered"
      envelopeDigest := "sha256:env-ok-v1"
    }
    let ctx : ResumeContext := {
      currentTick := 1200
      minValidEpoch := 10
      expectedEnvelopeDigest := "sha256:env-ok-v1"
      expectedIntegrityDigest := "sha256:state-ok-v1"
      envelope := canonicalEnvelope
    }
    resume ctx tampered = .halted .integrityMismatch := by
  decide

end Arkhe.ContainmentCore
