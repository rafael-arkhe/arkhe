/-
  AgievmSeams/SafetyPlane.lean
  SPDX-License-Identifier: MIT

  Modelo formal do `SafetyPlane` canônico
  (`rafael-arkhe/arkhe-chain:contracts/agievm/src/SafetyPlane.sol:L200-L250,L355-L403`),
  impondo precedência estrita e irreversibilidade de `permanentSafetyVeto`.
-/

import AgievmSeams.ReasonCodes
import AgievmSeams.ChatModel

namespace AgievmSeams

/-- Hash canônico de uma proposta de ação (`bytes32`). -/
abbrev ProposalHash := String

/-- Estado da política Aegis ativa avaliada pelo `SafetyPlane`. -/
inductive PolicyStatus where
  | active (boundModelId : Option ModelId)
  | unknown
  | expired
  | revoked
  deriving Repr, DecidableEq, BEq

/-- Estado do plano de segurança AGIEVM (`SafetyPlane.sol`). -/
structure SafetyPlane where
  permanentSafetyVeto : ProposalHash → Bool
  circuitBreakerTripped : Bool
  heartbeatEnforced : Bool
  heartbeatTtlSeconds : Nat
  lastHeartbeatTimestamp : Nat
  lastHeartbeatBlockHeight : Nat
  vetoedProposal : ProposalHash → Bool
  pausedModel : ModelId → Bool
  policyStatus : PolicyStatus
  allowedModels : ModelId → Bool
  rateLimitExceeded : ModelId → Bool

/-- Retorna `true` se a supervisão de heartbeat estiver desabilitada ou se o último
    heartbeat Juno `x/clock` v2 estiver dentro do TTL (`SafetyPlane.isHeartbeatFresh`). -/
def SafetyPlane.isHeartbeatFresh (sp : SafetyPlane) (nowTs : Nat) : Bool :=
  if !sp.heartbeatEnforced then
    true
  else if sp.heartbeatTtlSeconds == 0 || sp.lastHeartbeatTimestamp == 0 || sp.lastHeartbeatBlockHeight == 0 then
    false
  else if nowTs < sp.lastHeartbeatTimestamp then
    false
  else
    (nowTs - sp.lastHeartbeatTimestamp) <= sp.heartbeatTtlSeconds

/-- Registra um `SAFETY_VETO` assinado irreversível em modo append-only
    (`SafetyPlane.recordSignedSafetyVeto`). -/
def SafetyPlane.recordSignedSafetyVeto
    (sp : SafetyPlane)
    (proposalHash : ProposalHash) : SafetyPlane :=
  { sp with
    permanentSafetyVeto := fun h => if h = proposalHash then true else sp.permanentSafetyVeto h
    vetoedProposal := fun h => if h = proposalHash then true else sp.vetoedProposal h }

/-- Atualiza o veto explícito de guardião (`SafetyPlane.setProposalVeto`).
    Recusa remover um `permanentSafetyVeto` já registrado (irreversibilidade). -/
def SafetyPlane.setProposalVeto
    (sp : SafetyPlane)
    (proposalHash : ProposalHash)
    (vetoed : Bool) : SafetyPlane :=
  if !vetoed && sp.permanentSafetyVeto proposalHash then
    sp
  else
    { sp with
      vetoedProposal := fun h => if h = proposalHash then vetoed else sp.vetoedProposal h }

/-- Avalia a ação na ordem estrita de precedência de `SafetyPlane.isActionAllowed` / `evaluateAction`:
    0. `permanentSafetyVeto` -> `SAFETY_VETO`
    1. `circuitBreakerTripped` -> `REJECTED_CIRCUIT_BREAKER`
    2. `!isHeartbeatFresh nowTs` -> `REJECTED_INDETERMINATE`
    3. `vetoedProposal || pausedModel` -> `REJECTED_SAFETY_PLANE`
    4. política Aegis inativa ou incompatível -> código de política correspondente
    5. `!allowedModels` -> `REJECTED_MODEL_NOT_ALLOWED`
    6. `rateLimitExceeded` -> `REJECTED_RATE_LIMIT`
    7. caso contrário -> `(true, APPROVED)`. -/
def SafetyPlane.evaluateAction
    (sp : SafetyPlane)
    (nowTs : Nat)
    (proposalHash : ProposalHash)
    (modelId : ModelId) : Bool × ReasonCode :=
  if sp.permanentSafetyVeto proposalHash then
    (false, .SAFETY_VETO)
  else if sp.circuitBreakerTripped then
    (false, .REJECTED_CIRCUIT_BREAKER)
  else if !sp.isHeartbeatFresh nowTs then
    (false, .REJECTED_INDETERMINATE)
  else if sp.vetoedProposal proposalHash || sp.pausedModel modelId then
    (false, .REJECTED_SAFETY_PLANE)
  else
    match sp.policyStatus with
    | .unknown => (false, .REJECTED_UNKNOWN_POLICY)
    | .expired => (false, .REJECTED_POLICY_EXPIRED)
    | .revoked => (false, .REJECTED_POLICY_REVOKED)
    | .active boundModel =>
      match boundModel with
      | some expectedModel =>
        if expectedModel != modelId then
          (false, .REJECTED_POLICY_MODEL_MISMATCH)
        else if !sp.allowedModels modelId then
          (false, .REJECTED_MODEL_NOT_ALLOWED)
        else if sp.rateLimitExceeded modelId then
          (false, .REJECTED_RATE_LIMIT)
        else
          (true, .APPROVED)
      | none =>
        if !sp.allowedModels modelId then
          (false, .REJECTED_MODEL_NOT_ALLOWED)
        else if sp.rateLimitExceeded modelId then
          (false, .REJECTED_RATE_LIMIT)
        else
          (true, .APPROVED)

end AgievmSeams
