/-
  AgievmSeams/ActionGate.lean
  SPDX-License-Identifier: MIT

  Modelo formal do pipeline fail-closed de 7 etapas `_preflightAndResolve` e `_executeAndAnchor`
  de `rafael-arkhe/arkhe-chain:contracts/agievm/src/ActionGate.sol` (L858-L932, L978-L1247).
-/

import AgievmSeams.ReasonCodes
import AgievmSeams.ChatModel
import AgievmSeams.ModelRegistry
import AgievmSeams.SafetyPlane

namespace AgievmSeams

/-- Resultado da verificação de assinatura com defesa low-s (`ActionGate.sol:L1121-L1126`). -/
structure SignatureCheck where
  schemeSupported : Bool
  lowS : Bool
  signatureValid : Bool
  deriving Repr, DecidableEq, BEq

/-- Estado de atestação de confiança para decaimento monotônico (`ActionGate.sol:L978-L1003`). -/
structure TrustCheck where
  enforcementEnabled : Bool
  attested : Bool
  lastVerifiedAt : Nat
  decayLambda : Nat
  effectiveTrust : Nat
  minEffectiveTrust : Nat
  deriving Repr, DecidableEq, BEq

/-- Estado de pinagem de skill no `AegisPolicyRegistry` (`ActionGate.sol:L1006-L1025`). -/
inductive SkillPinState where
  | valid
  | unpinned
  | revoked
  | hashMismatch
  deriving Repr, DecidableEq, BEq

/-- Evidência de verificação duplo fator ZK + TEE (`ActionGate.sol:L1196-L1247`). -/
structure DualFactorEvidence where
  hasDualFactor : Bool
  hasTeeAttestation : Bool
  zkProofValid : Bool
  teeAttestationValid : Bool
  deriving Repr, DecidableEq, BEq

/-- Requisição de preflight e execução submetida ao `ActionGate`. -/
structure ActionRequest where
  nowTs : Nat
  proposalHash : ProposalHash
  modelId : ModelId
  prompt : Prompt
  nonce : Nat
  signature : SignatureCheck
  trust : TrustCheck
  unknownCapabilities : Bool
  checkAegisSkill : Bool
  skillPin : SkillPinState
  dualFactor : DualFactorEvidence
  deriving Repr, DecidableEq, BEq

/-- Recibo formal de execução do pipeline de 7 etapas do `ActionGate`. -/
structure GateReceipt where
  approved : Bool
  reasonCode : ReasonCode
  chat_calls : Nat
  lastNonce : Nat
  answer : Option Answer
  deriving Repr, DecidableEq, BEq

/-- Etapa 2: verifica suporte ao esquema, normalização low-s e validade da assinatura. -/
def checkSignature (sig : SignatureCheck) : Bool × ReasonCode :=
  if !sig.schemeSupported then
    (false, .REJECTED_UNSUPPORTED_SIGNATURE_SCHEME)
  else if !sig.lowS then
    (false, .REJECTED_HIGH_S_SIGNATURE)
  else if !sig.signatureValid then
    (false, .REJECTED_INVALID_SIGNATURE)
  else
    (true, .APPROVED)

/-- Etapa 3: verifica decaimento monotônico de confiança atestada em modo fail-closed. -/
def checkTrust (trust : TrustCheck) (nowTs : Nat) : Bool × ReasonCode :=
  if !trust.enforcementEnabled then
    (true, .APPROVED)
  else if !trust.attested || trust.lastVerifiedAt == 0 || trust.lastVerifiedAt > nowTs
      || trust.decayLambda == 0 || trust.effectiveTrust < trust.minEffectiveTrust then
    (false, .REJECTED_LOW_TRUST)
  else
    (true, .APPROVED)

/-- Etapa 5: verifica capacidades desconhecidas e pinagem de skill Aegis. -/
def checkSkillPin
    (unknownCapabilities : Bool)
    (checkAegisSkill : Bool)
    (skillPin : SkillPinState) : Bool × ReasonCode :=
  if unknownCapabilities then
    (false, .REJECTED_POLICY_VIOLATION)
  else if !checkAegisSkill then
    (true, .APPROVED)
  else
    match skillPin with
    | .valid => (true, .APPROVED)
    | .unpinned => (false, .REJECTED_UNPINNED_SKILL)
    | .revoked => (false, .REJECTED_REVOKED_SKILL)
    | .hashMismatch => (false, .REJECTED_SKILL_HASH_MISMATCH)

/-- Etapa 7: verifica ciclo de vida do esquema de prova do modelo e duplo fator ZK + TEE. -/
def checkModelProofScheme
    (registry : ModelRegistry)
    (entry : ModelEntry)
    (nowTs : Nat)
    (df : DualFactorEvidence) : Bool × ReasonCode :=
  match entry.proof_scheme_id with
  | none => (true, .APPROVED)
  | some schemeId =>
    let (active, schemeReason, requiresTee) := registry.evaluateProofScheme schemeId nowTs
    if !active then
      (false, schemeReason)
    else if !requiresTee then
      (true, .APPROVED)
    else if !df.hasDualFactor || !df.hasTeeAttestation then
      (false, .REJECTED_MISSING_TEE_ATTESTATION)
    else if !df.zkProofValid then
      (false, .REJECTED_INVALID_ZK_PROOF)
    else if !df.teeAttestationValid then
      (false, .REJECTED_INVALID_TEE_ATTESTATION)
    else
      (true, .APPROVED)

/-- Constrói recibo de rejeição fail-closed preservando `lastNonce` e `chat_calls = 0`. -/
def mkRejectedReceipt (code : ReasonCode) (prevNonce : Nat) : GateReceipt :=
  { approved := false
    reasonCode := code
    chat_calls := 0
    lastNonce := prevNonce
    answer := none }

/-- Pipeline completo de 7 etapas (`_preflightAndResolve` + `_executeAndAnchor`):
    1. `safetyPlane.evaluateAction`
    2. Assinatura e low-s (`checkSignature`)
    3. Decaimento de confiança (`checkTrust`)
    4. Nonce estritamente monotônico (`req.nonce > prevNonce`)
    5. Capacidades e pinagem de skill Aegis (`checkSkillPin`)
    6. Resolução no `ModelRegistry` (`registry.resolve req.modelId`)
    7. Ciclo de vida do esquema de prova e duplo fator ZK + TEE (`checkModelProofScheme`)
    Somente com aprovação em todas as 7 etapas atualiza `lastNonce` e chama `IChatModel.chat`. -/
def executeAction
    (registry : ModelRegistry)
    (safetyPlane : SafetyPlane)
    (prevNonce : Nat)
    (req : ActionRequest) : GateReceipt :=
  -- 1. SafetyPlane
  let (safetyOk, safetyReason) :=
    safetyPlane.evaluateAction req.nowTs req.proposalHash req.modelId
  if !safetyOk then
    mkRejectedReceipt safetyReason prevNonce
  else
    -- 2. Signature & low-s
    let (sigOk, sigReason) := checkSignature req.signature
    if !sigOk then
      mkRejectedReceipt sigReason prevNonce
    else
      -- 3. Trust decay
      let (trustOk, trustReason) := checkTrust req.trust req.nowTs
      if !trustOk then
        mkRejectedReceipt trustReason prevNonce
      else
        -- 4. Monotonic nonce
        if req.nonce <= prevNonce then
          mkRejectedReceipt .REJECTED_REPLAY_NONCE prevNonce
        else
          -- 5. Capabilities & Aegis skill pin
          let (skillOk, skillReason) :=
            checkSkillPin req.unknownCapabilities req.checkAegisSkill req.skillPin
          if !skillOk then
            mkRejectedReceipt skillReason prevNonce
          else
            -- 6. ModelRegistry.resolve
            match registry.resolve req.modelId with
            | none =>
              mkRejectedReceipt .REJECTED_UNKNOWN_MODEL prevNonce
            | some entry =>
              -- 7. Proof scheme & dual-factor TEE/ZK
              let (schemeOk, schemeReason) :=
                checkModelProofScheme registry entry req.nowTs req.dualFactor
              if !schemeOk then
                mkRejectedReceipt schemeReason prevNonce
              else
                let ans := entry.model.chat req.prompt
                { approved := true
                  reasonCode := .APPROVED
                  chat_calls := 1
                  lastNonce := req.nonce
                  answer := some ans }

end AgievmSeams
