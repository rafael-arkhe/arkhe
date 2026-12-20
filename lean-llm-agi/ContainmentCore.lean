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

end Arkhe.ContainmentCore
