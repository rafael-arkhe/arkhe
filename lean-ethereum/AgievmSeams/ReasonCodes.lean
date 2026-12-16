/-
  AgievmSeams/ReasonCodes.lean
  SPDX-License-Identifier: MIT

  Espelho formal std-only em Lean 4 dos 46 códigos canônicos de decisão definidos em
  `rafael-arkhe/arkhe-chain:contracts/agievm/src/ReasonCodes.sol` (Stages 0 a 3).
-/

namespace AgievmSeams

/-- Os 46 códigos canônicos de decisão do AGIEVM (`ReasonCodes.sol:L7-L66`). -/
inductive ReasonCode where
  -- Códigos base de execução (Stages 0 a 2)
  | APPROVED
  | REJECTED_SAFETY_PLANE
  | REJECTED_GUARDIAN_PAUSED
  | REJECTED_RATE_LIMIT
  | REJECTED_POLICY_VIOLATION
  | REJECTED_MODEL_NOT_ALLOWED
  | REJECTED_UNSUPPORTED_SIGNATURE_SCHEME
  | REJECTED_INVALID_SIGNATURE
  | REJECTED_REPLAY_NONCE
  | REJECTED_UNKNOWN_MODEL
  -- Códigos do plano de segurança e políticas Aegis (Stage 3)
  | REJECTED_CIRCUIT_BREAKER
  | REJECTED_UNKNOWN_POLICY
  | REJECTED_POLICY_EXPIRED
  | REJECTED_POLICY_REVOKED
  | REJECTED_POLICY_MODEL_MISMATCH
  -- Códigos do MetacognitiveGate (MG-1 a MG-7)
  | AUTHORIZED_FOR_INTEGRATION
  | REJECTED_UNAUTHORIZED_SIGNER
  | REJECTED_INVALID_METRICS
  | REJECTED_AUTHORITY_VIOLATION
  | REJECTED_APPROVAL_REPLAY
  | REJECTED_FALSIFIED_METRICS
  | REJECTED_STALE_PREDECESSOR
  | REJECTED_DELTA_NORM_VIOLATION
  | REJECTED_BUDGET_EXHAUSTED
  | REJECTED_CATASTROPHIC_FORGETTING_RISK
  | REJECTED_CUMULATIVE_BUDGET_EXCEEDED
  -- Códigos da fachada AGI-N1 (Stage 0..3 + M6, G1 a G4 fail-closed)
  | REJECTED_INSUFFICIENT_EVIDENCE
  | REJECTED_INDETERMINATE
  | SAFETY_VETO
  | REJECTED_MODEL_NOT_PINNED
  | REJECTED_COMPLIANCE_VIOLATION
  -- Códigos da integração Arkhe–Juno (PinnedSkillRegistry e ReceiptAnchor)
  | REJECTED_UNPINNED_SKILL
  | REJECTED_REVOKED_SKILL
  | REJECTED_SKILL_HASH_MISMATCH
  | REJECTED_HIGH_S_SIGNATURE
  | REJECTED_RATE_LIMIT_EXCEEDED
  | REJECTED_UNAUTHORIZED_RELAYER
  -- Códigos de decaimento de confiança (Trust Decay) e Mandato DAO
  | REJECTED_LOW_TRUST
  | REJECTED_NO_MANDATE
  | REJECTED_INSUFFICIENT_TRUST
  -- Códigos de verificação duplo fator ZK/PQ + TEE e ciclo de vida de esquemas de prova
  | REJECTED_DEPRECATED_PROOF_SCHEME
  | REJECTED_UNSUPPORTED_PROOF_SCHEME
  | REJECTED_INVALID_PROOF
  | REJECTED_MISSING_TEE_ATTESTATION
  | REJECTED_INVALID_TEE_ATTESTATION
  | REJECTED_INVALID_ZK_PROOF
  deriving Repr, DecidableEq, BEq

/-- Retorna `true` se e somente se o código autoriza a execução de `IChatModel.chat`. -/
def ReasonCode.isApproved : ReasonCode → Bool
  | .APPROVED => true
  | _ => false

/-- Retorna `true` se e somente se o código autoriza integração metacognitiva. -/
def ReasonCode.isIntegrationAuthorized : ReasonCode → Bool
  | .AUTHORIZED_FOR_INTEGRATION => true
  | _ => false

/-- Retorna `true` para todo código que bloqueia a execução de `IChatModel.chat` (fail-closed). -/
def ReasonCode.isBlocking (code : ReasonCode) : Bool :=
  !code.isApproved

end AgievmSeams
